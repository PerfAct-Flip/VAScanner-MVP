import { Plus, X } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Link } from "react-router-dom";

import { PageHeader } from "@/components/page-header";
import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ScrollArea } from "@/components/ui/scroll-area";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { useAgents } from "@/hooks/use-agents";
import { useAssets } from "@/hooks/use-assets";
import { useCreateScan, useRetryScan, useScans } from "@/hooks/use-scans";
import type {
  CredentialAuthMethod,
  CredentialCreate,
  CredentialType,
  ScanEngineChoice,
  ScanType,
  SnmpAuthAlgorithm,
  SnmpPrivacyAlgorithm,
  SnmpVersion,
} from "@/lib/types";

interface CredentialRow {
  id: string;
  type: CredentialType;
  authMethod: CredentialAuthMethod;
  username: string;
  secret: string;
  keyPhrase: string;
  domain: string;
  snmpVersion: SnmpVersion;
  snmpAuthAlgorithm: SnmpAuthAlgorithm;
  snmpPrivacyAlgorithm: SnmpPrivacyAlgorithm | "";
  snmpPrivacyPassword: string;
  port: string;
}

const ENGINE_LABELS: Record<ScanEngineChoice, string> = {
  discover: "Discovery (ping-sweep + port check)",
  nuclei: "Nuclei",
  openvas: "OpenVAS / Authenticated Audit",
};

// crypto.randomUUID() only exists in secure contexts (HTTPS/localhost) — this
// app is served over plain HTTP on a bare IP, where it's undefined and throws.
function newRowId(): string {
  return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

function emptyCredentialRow(): CredentialRow {
  return {
    id: newRowId(),
    type: "ssh",
    authMethod: "password",
    username: "",
    secret: "",
    keyPhrase: "",
    domain: "",
    snmpVersion: "v2c",
    snmpAuthAlgorithm: "sha1",
    snmpPrivacyAlgorithm: "",
    snmpPrivacyPassword: "",
    port: "",
  };
}

function NewScanDialog() {
  const [open, setOpen] = useState(false);
  const [type, setType] = useState<ScanType>("external");
  const [assetIds, setAssetIds] = useState<number[]>([]);
  const [agentId, setAgentId] = useState<string>("");
  const [credentials, setCredentials] = useState<CredentialRow[]>([]);
  const [engines, setEngines] = useState<Record<ScanEngineChoice, boolean>>({
    discover: true,
    nuclei: true,
    openvas: true,
  });
  const { data: assets, isLoading: assetsLoading } = useAssets();
  const { data: agents, isLoading: agentsLoading } = useAgents();
  const createScan = useCreateScan();

  const internalAgents = (agents ?? []).filter((a) => a.type === "internal");
  const isInternal = type === "internal";
  const engineChoices: ScanEngineChoice[] = isInternal ? ["discover", "nuclei", "openvas"] : ["nuclei", "openvas"];
  const selectedEngines = engineChoices.filter((e) => engines[e]);
  const validCredentials: CredentialCreate[] = credentials
    .filter((c) => {
      if (c.type === "snmp") {
        if (c.snmpVersion === "v3") {
          const privValid =
            (c.snmpPrivacyAlgorithm === "" && c.snmpPrivacyPassword === "") ||
            (c.snmpPrivacyAlgorithm !== "" && c.snmpPrivacyPassword !== "");
          return c.username.trim() !== "" && c.secret !== "" && privValid;
        }
        return c.secret.trim() !== "";
      }
      return c.username.trim() !== "" && c.secret.trim() !== "";
    })
    .map((c) => {
      const portField = c.port.trim() !== "" ? { port: Number(c.port) } : {};
      if (c.type === "snmp") {
        if (c.snmpVersion === "v3") {
          return {
            type: "snmp",
            username: c.username.trim(),
            secret: c.secret,
            snmp_version: "v3",
            snmp_auth_algorithm: c.snmpAuthAlgorithm,
            ...(c.snmpPrivacyAlgorithm !== "" && c.snmpPrivacyPassword !== ""
              ? {
                  snmp_privacy_algorithm: c.snmpPrivacyAlgorithm,
                  snmp_privacy_password: c.snmpPrivacyPassword,
                }
              : {}),
            ...portField,
          };
        }
        return {
          type: "snmp",
          secret: c.secret,
          snmp_version: c.snmpVersion,
          ...portField,
        };
      }

      const authMethod: CredentialAuthMethod = c.type === "ssh" ? c.authMethod : "password";
      return {
        type: c.type,
        username: c.username.trim(),
        secret: authMethod === "key" ? c.secret.trim() : c.secret,
        ...(c.type === "ssh" ? { auth_method: authMethod } : {}),
        ...(c.type === "ssh" && authMethod === "key" && c.keyPhrase !== "" ? { key_phrase: c.keyPhrase } : {}),
        ...(c.type === "smb" && c.domain.trim() !== "" ? { domain: c.domain.trim() } : {}),
        ...portField,
      };
    });

  const needsAssetsForNoDiscover = isInternal && !engines.discover && assetIds.length === 0;
  // Not blocking: missing a credential for OpenVAS is a predictable,
  // recoverable situation, not a reason to refuse the whole scan — the
  // backend just skips that one engine and returns a warning explaining
  // why, shown as a toast after submission.
  const willSkipOpenvas = isInternal && engines.openvas && validCredentials.length === 0;
  // Also not blocking: an offline agent may just be asleep right now — the
  // scan is queued and will start automatically once it reconnects, same
  // as the backend's own warning on submit.
  const selectedAgentOffline = isInternal && agentId !== "" && internalAgents.find((a) => String(a.id) === agentId)?.online === false;
  const canSubmit =
    (isInternal ? agentId !== "" : assetIds.length > 0) && selectedEngines.length > 0 && !needsAssetsForNoDiscover;

  function toggleAsset(id: number, checked: boolean) {
    setAssetIds((prev) => (checked ? [...prev, id] : prev.filter((a) => a !== id)));
  }

  function toggleEngine(name: ScanEngineChoice, checked: boolean) {
    setEngines((prev) => ({ ...prev, [name]: checked }));
  }

  function updateCredential(id: string, patch: Partial<CredentialRow>) {
    setCredentials((prev) => prev.map((c) => (c.id === id ? { ...c, ...patch } : c)));
  }

  function removeCredential(id: string) {
    setCredentials((prev) => prev.filter((c) => c.id !== id));
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!canSubmit) return;

    createScan.mutate(
      isInternal
        ? {
            type,
            asset_ids: assetIds,
            agent_id: Number(agentId),
            credentials: validCredentials,
            engines: selectedEngines,
          }
        : {
            type,
            asset_ids: assetIds,
            engines: selectedEngines,
            ...(engines.openvas && validCredentials.length > 0 ? { credentials: validCredentials } : {}),
          },
      {
        onSuccess: () => {
          setOpen(false);
          setAssetIds([]);
          setAgentId("");
          setCredentials([]);
          setEngines({ discover: true, nuclei: true, openvas: true });
        },
      },
    );
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger render={<Button />}>
        <Plus className="size-4" />
        New scan
      </DialogTrigger>
      <DialogContent className="sm:max-w-xl">
        <form onSubmit={handleSubmit}>
          <DialogHeader>
            <DialogTitle>Start a new scan</DialogTitle>
            <DialogDescription>
              {isInternal
                ? "The chosen agent runs whichever engines you select below against its network."
                : "The selected engines run in parallel against the target assets."}
            </DialogDescription>
          </DialogHeader>

          <div className="grid gap-4 py-4">
            <div className="grid gap-2">
              <Label>Scan type</Label>
              <Select value={type} onValueChange={(v) => setType(v as ScanType)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="external">External</SelectItem>
                  <SelectItem value="internal">Internal</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="grid gap-2">
              <Label>Engines to run</Label>
              <div className="flex flex-wrap gap-4">
                {engineChoices.map((name) => (
                  <label key={name} className="flex cursor-pointer items-center gap-2 text-sm">
                    <Checkbox
                      checked={engines[name]}
                      onCheckedChange={(checked) => toggleEngine(name, checked === true)}
                    />
                    {ENGINE_LABELS[name]}
                  </label>
                ))}
              </div>
              {selectedEngines.length === 0 && (
                <p className="text-xs text-destructive">Select at least one engine.</p>
              )}
              {needsAssetsForNoDiscover && (
                <p className="text-xs text-destructive">
                  Skipping Discovery requires pre-seeding at least one asset below.
                </p>
              )}
              {willSkipOpenvas && (
                <p className="text-xs text-amber-600 dark:text-amber-500">
                  No credential added below — OpenVAS / SSH Audit will be skipped for this scan rather than
                  failing. Add one below if you want it to run, or ignore this to scan without it.
                </p>
              )}
            </div>

            {isInternal && (
              <div className="grid gap-2">
                <Label>Presence Agent</Label>
                {agentsLoading ? (
                  <Skeleton className="h-9 w-full" />
                ) : internalAgents.length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    No internal agents registered yet — install and run the Presence Agent on a
                    machine inside the target network first.
                  </p>
                ) : (
                  <Select value={agentId} onValueChange={(v) => setAgentId(v ?? "")}>
                    <SelectTrigger>
                      <SelectValue placeholder="Select an agent" />
                    </SelectTrigger>
                    <SelectContent>
                      {internalAgents.map((agent) => (
                        <SelectItem key={agent.id} value={String(agent.id)}>
                          {agent.name} · {agent.online ? "online" : "offline"}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
                {selectedAgentOffline && (
                  <p className="text-xs text-amber-600 dark:text-amber-500">
                    This agent hasn't checked in recently and may be offline — the scan will queue and
                    start automatically once it reconnects.
                  </p>
                )}
              </div>
            )}

            <div className="grid gap-2">
              <Label>
                {isInternal ? (engines.discover ? "Pre-seed assets (optional)" : "Target assets") : "Target assets"}
              </Label>
              {isInternal && (
                <p className="text-xs text-muted-foreground">
                  {engines.discover
                    ? "The agent discovers live hosts on its network automatically — pick assets here only if you want to scan specific known hosts in addition to what it finds."
                    : "Discovery is unchecked above, so nothing will be found automatically — pick at least one asset to scan directly."}
                </p>
              )}
              {assetsLoading ? (
                <Skeleton className="h-32 w-full" />
              ) : !assets || assets.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  {isInternal
                    ? engines.discover
                      ? "No assets to pre-seed — that's fine, the agent will discover targets itself."
                      : "No assets available — add one first, or check Discovery above."
                    : "No assets available — add an asset first."}
                </p>
              ) : (
                <ScrollArea className="h-48 rounded-md border">
                  <div className="space-y-1 p-3">
                    {assets.map((asset) => (
                      <label
                        key={asset.id}
                        className="flex cursor-pointer items-center gap-3 rounded px-2 py-1.5 text-sm hover:bg-accent"
                      >
                        <Checkbox
                          checked={assetIds.includes(asset.id)}
                          onCheckedChange={(checked) => toggleAsset(asset.id, checked === true)}
                        />
                        <span className="font-medium">{asset.hostname ?? asset.ip_address}</span>
                        {asset.hostname && asset.ip_address && (
                          <span className="text-muted-foreground">{asset.ip_address}</span>
                        )}
                      </label>
                    ))}
                  </div>
                </ScrollArea>
              )}
            </div>

            {(isInternal || engines.openvas) && (
              <div className="grid gap-2">
                <div className="flex items-center justify-between">
                  <Label>
                    {isInternal
                      ? engines.openvas
                        ? "Credentials (needed for OpenVAS / Authenticated Audit)"
                        : "Credentials (optional)"
                      : "Credentials (optional, for OpenVAS)"}
                  </Label>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setCredentials((prev) => [...prev, emptyCredentialRow()])}
                  >
                    <Plus className="size-4" />
                    Add credential
                  </Button>
                </div>
                <p className="text-xs text-muted-foreground">
                  {isInternal
                    ? "Used for authenticated checks (Linux SSH, Windows SMB, ESXi, SNMP) against discovered hosts. Each credential is tried against every target — leave empty and OpenVAS / Authenticated Audit will just be skipped for this scan rather than failing."
                    : "Optional SSH (Linux), SMB (Windows), ESXi, or SNMP credentials attached to the OpenVAS target for authenticated checks. Leave empty to run an unauthenticated external scan."}
                </p>
                {credentials.map((cred) => {
                  const isSshKey = cred.type === "ssh" && cred.authMethod === "key";
                  const isSnmpV3 = cred.type === "snmp" && cred.snmpVersion === "v3";
                  const defaultPortPlaceholder =
                    cred.type === "ssh"
                      ? "22"
                      : cred.type === "smb"
                        ? "445"
                        : cred.type === "esxi"
                          ? "443"
                          : "161";

                  return (
                    <div key={cred.id} className="space-y-2 rounded-md border p-2.5">
                      <div className="grid grid-cols-[95px_minmax(0,1fr)_80px_auto] gap-2">
                        <Select
                          value={cred.type}
                          onValueChange={(v) => {
                            const nextType = (v ?? "ssh") as CredentialType;
                            updateCredential(cred.id, {
                              type: nextType,
                              ...(nextType !== "ssh" ? { authMethod: "password", keyPhrase: "" } : {}),
                              ...(nextType !== "smb" ? { domain: "" } : {}),
                              ...(nextType !== "snmp"
                                ? { snmpPrivacyAlgorithm: "", snmpPrivacyPassword: "" }
                                : {}),
                            });
                          }}
                        >
                          <SelectTrigger className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="ssh">SSH</SelectItem>
                            <SelectItem value="smb">SMB</SelectItem>
                            <SelectItem value="esxi">ESXi</SelectItem>
                            <SelectItem value="snmp">SNMP</SelectItem>
                          </SelectContent>
                        </Select>

                        {cred.type === "snmp" ? (
                          <Select
                            value={cred.snmpVersion}
                            onValueChange={(v) =>
                              updateCredential(cred.id, {
                                snmpVersion: (v ?? "v2c") as SnmpVersion,
                                ...(v !== "v3"
                                  ? { username: "", snmpPrivacyAlgorithm: "", snmpPrivacyPassword: "" }
                                  : {}),
                              })
                            }
                          >
                            <SelectTrigger className="w-full">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="v1">SNMP v1</SelectItem>
                              <SelectItem value="v2c">SNMP v2c</SelectItem>
                              <SelectItem value="v3">SNMP v3</SelectItem>
                            </SelectContent>
                          </Select>
                        ) : (
                          <Input
                            placeholder={
                              cred.type === "smb"
                                ? "Username (or DOMAIN\\user)"
                                : cred.type === "esxi"
                                  ? "Username (e.g. root)"
                                  : "Username"
                            }
                            value={cred.username}
                            onChange={(e) => updateCredential(cred.id, { username: e.target.value })}
                          />
                        )}

                        <Input
                          placeholder={defaultPortPlaceholder}
                          inputMode="numeric"
                          value={cred.port}
                          onChange={(e) => updateCredential(cred.id, { port: e.target.value })}
                        />
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => removeCredential(cred.id)}
                          aria-label="Remove credential"
                        >
                          <X className="size-4" />
                        </Button>
                      </div>

                      {cred.type === "ssh" && (
                        <div className="grid grid-cols-[120px_minmax(0,1fr)] gap-2">
                          <Select
                            value={cred.authMethod}
                            onValueChange={(v) =>
                              updateCredential(cred.id, {
                                authMethod: (v ?? "password") as CredentialAuthMethod,
                                secret: "",
                                keyPhrase: "",
                              })
                            }
                          >
                            <SelectTrigger className="w-full">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="password">Password</SelectItem>
                              <SelectItem value="key">SSH Key</SelectItem>
                            </SelectContent>
                          </Select>
                          {isSshKey ? (
                            <Input
                              type="password"
                              placeholder="Key passphrase (optional)"
                              value={cred.keyPhrase}
                              onChange={(e) => updateCredential(cred.id, { keyPhrase: e.target.value })}
                            />
                          ) : (
                            <Input
                              type="password"
                              placeholder="Password"
                              value={cred.secret}
                              onChange={(e) => updateCredential(cred.id, { secret: e.target.value })}
                            />
                          )}
                        </div>
                      )}

                      {cred.type === "smb" && (
                        <div className="grid grid-cols-[140px_minmax(0,1fr)] gap-2">
                          <Input
                            placeholder="Domain (optional)"
                            value={cred.domain}
                            onChange={(e) => updateCredential(cred.id, { domain: e.target.value })}
                          />
                          <Input
                            type="password"
                            placeholder="Password"
                            value={cred.secret}
                            onChange={(e) => updateCredential(cred.id, { secret: e.target.value })}
                          />
                        </div>
                      )}

                      {cred.type === "esxi" && (
                        <Input
                          type="password"
                          placeholder="ESXi password"
                          value={cred.secret}
                          onChange={(e) => updateCredential(cred.id, { secret: e.target.value })}
                        />
                      )}

                      {cred.type === "snmp" && !isSnmpV3 && (
                        <Input
                          type="password"
                          placeholder="Community string (e.g. public)"
                          value={cred.secret}
                          onChange={(e) => updateCredential(cred.id, { secret: e.target.value })}
                        />
                      )}

                      {cred.type === "snmp" && isSnmpV3 && (
                        <div className="space-y-2">
                          <div className="grid grid-cols-[minmax(0,1fr)_105px_minmax(0,1fr)] gap-2">
                            <Input
                              placeholder="SNMPv3 username"
                              value={cred.username}
                              onChange={(e) => updateCredential(cred.id, { username: e.target.value })}
                            />
                            <Select
                              value={cred.snmpAuthAlgorithm}
                              onValueChange={(v) =>
                                updateCredential(cred.id, {
                                  snmpAuthAlgorithm: (v ?? "sha1") as SnmpAuthAlgorithm,
                                })
                              }
                            >
                              <SelectTrigger className="w-full">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="sha1">SHA1</SelectItem>
                                <SelectItem value="md5">MD5</SelectItem>
                              </SelectContent>
                            </Select>
                            <Input
                              type="password"
                              placeholder="Auth passphrase"
                              value={cred.secret}
                              onChange={(e) => updateCredential(cred.id, { secret: e.target.value })}
                            />
                          </div>
                          <div className="grid grid-cols-[140px_minmax(0,1fr)] gap-2">
                            <Select
                              value={cred.snmpPrivacyAlgorithm || "none"}
                              onValueChange={(v) =>
                                updateCredential(cred.id, {
                                  snmpPrivacyAlgorithm:
                                    v === "none" || !v ? "" : (v as SnmpPrivacyAlgorithm),
                                  ...(v === "none" ? { snmpPrivacyPassword: "" } : {}),
                                })
                              }
                            >
                              <SelectTrigger className="w-full">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="none">No privacy</SelectItem>
                                <SelectItem value="aes">AES</SelectItem>
                                <SelectItem value="des">DES</SelectItem>
                              </SelectContent>
                            </Select>
                            {cred.snmpPrivacyAlgorithm !== "" && (
                              <Input
                                type="password"
                                placeholder="Privacy passphrase"
                                value={cred.snmpPrivacyPassword}
                                onChange={(e) =>
                                  updateCredential(cred.id, { snmpPrivacyPassword: e.target.value })
                                }
                              />
                            )}
                          </div>
                        </div>
                      )}

                      {isSshKey && (
                        <Textarea
                          className="min-h-24 font-mono text-xs"
                          placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                          value={cred.secret}
                          onChange={(e) => updateCredential(cred.id, { secret: e.target.value })}
                        />
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <DialogFooter>
            <Button type="submit" disabled={createScan.isPending || !canSubmit}>
              {createScan.isPending ? "Starting…" : "Start scan"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function ScansPage() {
  const { data: scans, isLoading } = useScans();
  const retryScan = useRetryScan();

  return (
    <div>
      <PageHeader
        title="Scans"
        description="Choose which engines to run per scan — Discovery, Nuclei, and OpenVAS/SSH Audit each run independently."
        action={<NewScanDialog />}
      />

      <Card>
        <CardContent className="p-0">
          {isLoading ? (
            <div className="space-y-2 p-6">
              {Array.from({ length: 4 }).map((_, i) => (
                <Skeleton key={i} className="h-10 w-full" />
              ))}
            </div>
          ) : !scans || scans.length === 0 ? (
            <div className="p-10 text-center text-sm text-muted-foreground">
              No scans yet. Start one from the Scans page.
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>ID</TableHead>
                  <TableHead>Type</TableHead>
                  <TableHead>Overall status</TableHead>
                  <TableHead>Nuclei</TableHead>
                  <TableHead>OpenVAS</TableHead>
                  <TableHead>Started</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {scans.map((scan) => {
                  const nuclei = scan.engines.find((e) => e.engine === "nuclei");
                  const openvas = scan.engines.find((e) => e.engine === "openvas");
                  return (
                    <TableRow key={scan.id}>
                      <TableCell className="text-muted-foreground">{scan.id}</TableCell>
                      <TableCell className="capitalize">{scan.type}</TableCell>
                      <TableCell>
                        <StatusBadge status={scan.status} />
                      </TableCell>
                      <TableCell>
                        {nuclei ? <StatusBadge status={nuclei.status} /> : "—"}
                      </TableCell>
                      <TableCell>
                        {openvas ? <StatusBadge status={openvas.status} /> : "—"}
                      </TableCell>
                      <TableCell className="text-muted-foreground">
                        {scan.start_time ? new Date(scan.start_time).toLocaleString() : "—"}
                      </TableCell>
                      <TableCell>
                        <div className="flex justify-end gap-2">
                          {scan.retryable && (
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => retryScan.mutate(scan.id)}
                              disabled={retryScan.isPending}
                            >
                              Retry
                            </Button>
                          )}
                          <Button variant="outline" size="sm" render={<Link to={`/scans/${scan.id}`} />}>
                            View
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
