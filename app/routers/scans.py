from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import Agent, Asset, Credential, Finding, Scan, ScanEngine, ScanEngineTarget, ScanTarget
from app.scanning.common import agent_is_online, clear_cancel, dns_resolves, reap_stale_engines, request_cancel
from app.scanning.crypto import encode_credential_secret, encrypt_secret
from app.scanning.orchestrator import ENGINES, execute_scan, retry_external_engines
from app.schemas import (
    AssetOut,
    CredentialCreate,
    FindingOut,
    ScanCreate,
    ScanEngineStatusOut,
    ScanFindingsOut,
    ScanOut,
    ScanStatusOut,
)

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])


def _failed_engines(db: Session, scan: Scan) -> list[ScanEngine]:
    """Engines eligible for retry: outright failed, or 'completed' overall
    (some target succeeded) while still having per-target failures recorded
    — e.g. a DNS blip on one host among ten. Shared by the retry endpoint
    (which needs the actual rows to reset) and the read endpoints (which
    only need to know whether a Retry button should show at all)."""
    partially_failed_engine_ids = {
        row.scan_engine_id
        for row in (
            db.query(ScanEngineTarget.scan_engine_id)
            .join(ScanEngine, ScanEngine.id == ScanEngineTarget.scan_engine_id)
            .filter(ScanEngine.scan_id == scan.id, ScanEngineTarget.status == "failed")
            .distinct()
        )
    }
    return [se for se in scan.engines if se.status == "failed" or se.id in partially_failed_engine_ids]


def _is_retryable(db: Session, scan: Scan) -> bool:
    return scan.status in ("failed", "completed") and bool(_failed_engines(db, scan))


def _persist_credentials(db: Session, scan_id: int, credentials: list[CredentialCreate]) -> None:
    for cred in credentials:
        packed = encode_credential_secret(cred.secret, cred.key_phrase, cred.snmp_privacy_password)
        db.add(
            Credential(
                scan_id=scan_id,
                type=cred.type,
                auth_method=cred.auth_method,
                username=cred.username,
                secret_encrypted=encrypt_secret(packed),
                snmp_version=cred.snmp_version,
                snmp_auth_algorithm=cred.snmp_auth_algorithm,
                snmp_privacy_algorithm=cred.snmp_privacy_algorithm,
                port=cred.port,
            )
        )


@router.post("", response_model=ScanOut, status_code=201)
def create_scan(payload: ScanCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    assets = db.query(Asset).filter(Asset.id.in_(payload.asset_ids)).all()
    found_ids = {a.id for a in assets}
    missing = set(payload.asset_ids) - found_ids
    if missing:
        raise HTTPException(status_code=404, detail=f"Unknown asset_ids: {sorted(missing)}")

    if payload.type == "internal":
        agent = db.get(Agent, payload.agent_id)
        if not agent or agent.type != "internal":
            raise HTTPException(status_code=404, detail=f"Unknown internal agent_id: {payload.agent_id}")

    warnings: list[str] = []

    if payload.type == "internal" and not agent_is_online(agent):
        warnings.append(
            f"Presence Agent '{agent.name}' hasn't checked in recently and may be offline — "
            "this scan will wait and start automatically once it reconnects."
        )

    scan = Scan(
        type=payload.type,
        status="queued",
        requested_engines=",".join(payload.engines) if payload.engines is not None else None,
    )
    db.add(scan)
    db.flush()

    for asset_id in payload.asset_ids:
        db.add(ScanTarget(scan_id=scan.id, asset_id=asset_id))

    # Predictable failure conditions are surfaced as a warning up front and
    # handled gracefully, not left to blow up an engine mid-scan: a target
    # hostname that doesn't currently resolve, or "openvas" requested with
    # no credential attached (that engine just isn't queued at all in that
    # case — see the "internal" branch below, and job_complete for the
    # equivalent default-engines case once discovery finishes).
    resolves_by_asset_id: dict[int, bool] = {}
    for a in assets:
        target = a.hostname or a.ip_address
        resolves_by_asset_id[a.id] = bool(target) and dns_resolves(target)
        if target and not resolves_by_asset_id[a.id]:
            warnings.append(f"'{target}' does not currently resolve via DNS — scans against it may fail.")

    if payload.type == "external":
        selected = payload.engines if payload.engines is not None else list(ENGINES)
        # nuclei and OpenVAS/GVM both re-check DNS per-target at run time
        # anyway (and skip just that one target if it fails — see
        # app/scanning/nuclei.py / openvas.py), so a *mixed* batch still
        # gets queued and runs against whatever does resolve. Only skip
        # queuing altogether when nothing in the batch has any chance of
        # succeeding — no point starting an engine (and, for OpenVAS,
        # spinning up a whole GVM task) known in advance to do nothing.
        if assets and not any(resolves_by_asset_id.values()):
            warnings.append("No selected target currently resolves via DNS — no engines were queued for this scan.")
        else:
            for engine_name in selected:
                db.add(
                    ScanEngine(scan_id=scan.id, engine=engine_name, status="queued", progress="Queued", progress_pct=0)
                )
            if payload.credentials and "openvas" in selected:
                for ctype, label in (("ssh", "SSH"), ("smb", "SMB"), ("esxi", "ESXi"), ("snmp", "SNMP")):
                    if sum(1 for c in payload.credentials if c.type == ctype) > 1:
                        warnings.append(
                            f"Multiple {label} credentials provided — OpenVAS targets accept one {label} credential "
                            "per scan, so only the first will be used."
                        )
                _persist_credentials(db, scan.id, payload.credentials)
    else:
        # Default (engines=None) or "discover" explicitly selected: start
        # with just the discovery job pinned to the chosen agent; nuclei/
        # openvas jobs get queued once discovery reports back what's
        # actually alive on that network (see POST /agents/jobs/{id}/complete,
        # which re-reads Scan.requested_engines to decide what to queue).
        # "discover" explicitly excluded: skip straight to the selected
        # engines against whatever assets were pre-seeded (validated
        # non-empty by ScanCreate in that case).
        run_discover = payload.engines is None or "discover" in payload.engines
        if run_discover:
            wants_openvas = payload.engines is None or "openvas" in payload.engines
            if wants_openvas and not payload.credentials:
                warnings.append(
                    "OpenVAS / SSH Audit needs a credential to run — it will be skipped once discovery completes."
                )
            db.add(
                ScanEngine(
                    scan_id=scan.id,
                    engine="discover",
                    status="queued",
                    progress="Queued",
                    progress_pct=0,
                    agent_id=payload.agent_id,
                )
            )
        else:
            has_credentials = bool(payload.credentials)
            for engine_name in payload.engines:
                if engine_name == "openvas" and not has_credentials:
                    warnings.append(
                        "OpenVAS / SSH Audit needs a credential to run — it was not queued for this scan."
                    )
                    continue
                db.add(
                    ScanEngine(
                        scan_id=scan.id,
                        engine=engine_name,
                        status="queued",
                        progress="Queued",
                        progress_pct=0,
                        agent_id=payload.agent_id,
                    )
                )
        _persist_credentials(db, scan.id, payload.credentials)

    db.commit()
    db.refresh(scan)

    # External: Nuclei and OpenVAS run as independent parallel jobs right away.
    # Internal: this just flips the scan to 'running' — the agent does the work.
    background_tasks.add_task(execute_scan, scan.id, list(found_ids))

    result = (
        db.query(Scan)
        .options(joinedload(Scan.engines))
        .filter(Scan.id == scan.id)
        .first()
    )
    return ScanOut.model_validate(result).model_copy(update={"warnings": warnings})


@router.get("", response_model=list[ScanOut])
def list_scans(db: Session = Depends(get_db)):
    reap_stale_engines(db)
    scans = db.query(Scan).options(joinedload(Scan.engines)).order_by(Scan.created_at.desc()).all()
    return [
        ScanOut.model_validate(s).model_copy(update={"retryable": _is_retryable(db, s)})
        for s in scans
    ]


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    reap_stale_engines(db)
    scan = db.query(Scan).options(joinedload(Scan.engines)).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanOut.model_validate(scan).model_copy(update={"retryable": _is_retryable(db, scan)})


@router.get("/{scan_id}/status", response_model=ScanStatusOut)
def scan_status(scan_id: int, db: Session = Depends(get_db)):
    reap_stale_engines(db)
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    engines = db.query(ScanEngine).filter_by(scan_id=scan_id).all()
    engine_data: dict[str, ScanEngineStatusOut] = {}
    for se in engines:
        findings_count = db.query(Finding).filter_by(scan_id=scan_id, engine=se.engine).count()
        engine_data[se.engine] = ScanEngineStatusOut(
            status=se.status,
            progress=se.progress or "",
            progress_pct=se.progress_pct or 0,
            error_message=se.error_message,
            findings_count=findings_count,
            started_at=se.started_at.isoformat() if se.started_at else None,
            finished_at=se.finished_at.isoformat() if se.finished_at else None,
        )

    return ScanStatusOut(scan_id=scan_id, overall_status=scan.status, engines=engine_data)


@router.get("/{scan_id}/findings", response_model=ScanFindingsOut)
def scan_findings(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    nuclei = db.query(Finding).filter_by(scan_id=scan_id, engine="nuclei").order_by(Finding.created_at.desc()).all()
    openvas = db.query(Finding).filter_by(scan_id=scan_id, engine="openvas").order_by(Finding.created_at.desc()).all()

    return ScanFindingsOut(
        scan_id=scan_id,
        nuclei=[FindingOut.model_validate(f) for f in nuclei],
        openvas=[FindingOut.model_validate(f) for f in openvas],
    )


@router.get("/{scan_id}/assets", response_model=list[AssetOut])
def scan_assets(scan_id: int, db: Session = Depends(get_db)):
    """Hosts in scope for this scan — for an internal scan with Discovery
    enabled, this is populated live as the agent finds hosts, not just the
    assets pre-seeded at creation time."""
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    return (
        db.query(Asset)
        .join(ScanTarget, ScanTarget.asset_id == Asset.id)
        .filter(ScanTarget.scan_id == scan_id)
        .order_by(Asset.ip_address)
        .all()
    )


@router.post("/{scan_id}/cancel", response_model=ScanOut)
def cancel_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).options(joinedload(Scan.engines)).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status not in ("queued", "running"):
        raise HTTPException(status_code=409, detail=f"Scan cannot be canceled in status '{scan.status}'")

    # Cooperative cancel: engine runners check this flag between targets/polls
    # and will stop and mark themselves 'canceled' rather than being force-killed.
    request_cancel(scan_id)

    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    for se in scan.engines:
        if se.status in ("queued", "running"):
            se.status = "canceled"
            se.progress = "Canceled by user"
            se.finished_at = now

    scan.status = "canceled"
    scan.end_time = now
    db.commit()
    db.refresh(scan)
    return scan


@router.post("/{scan_id}/retry", response_model=ScanOut)
def retry_scan(scan_id: int, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    scan = db.query(Scan).options(joinedload(Scan.engines)).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status not in ("failed", "completed"):
        raise HTTPException(status_code=409, detail=f"Scan cannot be retried in status '{scan.status}'")

    failed_engines = _failed_engines(db, scan)
    if not failed_engines:
        raise HTTPException(status_code=409, detail="No failed engines or targets to retry")

    # Reset only the engines that actually failed — one already-completed
    # (e.g. Nuclei succeeded, only OpenVAS failed) is left untouched, so a
    # retry never redoes or duplicates work that already succeeded.
    retried_engine_names: set[str] = set()
    for se in failed_engines:
        se.status = "queued"
        se.progress = "Queued"
        se.progress_pct = 0
        se.error_message = None
        se.started_at = None
        se.finished_at = None
        se.claimed_at = None
        retried_engine_names.add(se.engine)

    clear_cancel(scan_id)
    scan.status = "running"
    scan.end_time = None
    db.commit()
    db.refresh(scan)

    if scan.type == "external":
        asset_ids = [st.asset_id for st in db.query(ScanTarget).filter_by(scan_id=scan_id).all()]
        background_tasks.add_task(retry_external_engines, scan_id, asset_ids, retried_engine_names)
    # Internal: nothing to trigger here — the engine(s) are now 'queued' again
    # and the pinned agent will pick them up on its next poll.

    return (
        db.query(Scan)
        .options(joinedload(Scan.engines))
        .filter(Scan.id == scan.id)
        .first()
    )
