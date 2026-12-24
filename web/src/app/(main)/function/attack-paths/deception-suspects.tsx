"use client";

import * as React from "react";

import Link from "next/link";

import { RefreshCwIcon, VenetianMaskIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { DeceptionSignal } from "@/lib/types";

// FindingLinks renders the flagged host's findings as chips, each linking to its detail page.
// finding_ids and finding_refs are parallel arrays; the ref is the readable label, the id drives
// the link. A missing ref falls back to #id.
function FindingLinks({ ids, refs }: { ids: number[]; refs?: string[] }) {
  if (ids.length === 0) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {ids.map((id, i) => (
        <Link
          key={id}
          href={`/function/findings/detail?id=${id}`}
          className="rounded-md border px-2 py-0.5 text-xs hover:underline"
        >
          {refs?.[i] || `#${id}`}
        </Link>
      ))}
    </div>
  );
}

// DeceptionSuspectsPanel surfaces the deterministic deception pass: hosts whose verified
// findings confirm mutually-exclusive backend families (two database engines, two operating
// systems) — a decoy / honeypot tell worth an operator's eye. It annotates, never suppresses:
// the flagged findings keep their verdicts; this is a review signal on top.
//
// Reading the pass is gated on deception_detection_enabled, so a disabled feature 403s the
// fetch and the panel shows the enable hint. The pass is deterministic (no LLM), so the GET
// itself runs it and Rescan just re-fetches. It loads independently of the attack-path report.
export function DeceptionSuspectsPanel() {
  const [suspects, setSuspects] = React.useState<DeceptionSignal[] | null>(null);
  const [enabled, setEnabled] = React.useState(false);
  const [scanned, setScanned] = React.useState(0);
  const [loading, setLoading] = React.useState(false);
  const [refreshKey, setRefreshKey] = React.useState(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey is a nonce kept as a dep to reload after a rescan.
  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    api
      .deceptionSuspects()
      .then((r) => {
        if (!alive) return;
        setEnabled(Boolean(r.enabled));
        setScanned(r.hosts_scanned);
        setSuspects(r.suspects);
      })
      .catch(() => {
        // 403 when the feature is off, or a transient read error — either way show the empty
        // state. The enable hint depends on `enabled`, which stays false here.
        if (!alive) return;
        setEnabled(false);
        setSuspects([]);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [refreshKey]);

  const rescan = () => {
    setRefreshKey((k) => k + 1);
    toast.success(t("Re-scanning the findings corpus for deception signals…"));
  };

  const rows = suspects ?? [];

  let body: React.ReactNode;
  if (suspects === null) {
    body = <p className="text-muted-foreground text-sm">{t("Loading…")}</p>;
  } else if (!enabled) {
    body = (
      <p className="text-muted-foreground text-sm">
        {t("Enable deception detection in Settings to flag hosts whose findings contradict themselves.")}
      </p>
    );
  } else if (rows.length === 0) {
    body = (
      <p className="text-muted-foreground text-sm">
        {t("No deception signals across {count} host(s) scanned — no host asserts mutually-exclusive backends.", {
          count: scanned,
        })}
      </p>
    );
  } else {
    body = (
      <div className="flex flex-col gap-3">
        {rows.map((s) => (
          <div key={s.host} className="flex flex-col gap-1.5 border-b pb-3 last:border-b-0 last:pb-0">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <Badge
                variant="outline"
                className="border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400"
              >
                {t("Deception suspected")}
              </Badge>
              <span className="font-medium">{s.host}</span>
            </div>
            {s.exclusive_hits && s.exclusive_hits.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5">
                {s.exclusive_hits.map((h) => (
                  <span
                    key={h}
                    className="rounded-md border border-amber-500/30 bg-amber-500/5 px-2 py-0.5 text-amber-700 text-xs dark:text-amber-300"
                  >
                    {h}
                  </span>
                ))}
              </div>
            )}
            {s.reasons.length > 0 && (
              <ul className="ml-1 list-inside list-disc text-muted-foreground text-xs leading-snug">
                {s.reasons.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            )}
            <FindingLinks ids={s.finding_ids} refs={s.finding_refs} />
          </div>
        ))}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <VenetianMaskIcon className="size-4 text-muted-foreground" />
          <h2 className="font-medium text-sm">{t("Deception suspects")}</h2>
          <span className="text-muted-foreground text-xs">
            {t("Hosts whose verified findings confirm mutually-exclusive backends — a decoy / honeypot tell.")}
          </span>
          <div className="flex-1" />
          {enabled && (
            <Button size="sm" variant="outline" disabled={loading} onClick={rescan}>
              <RefreshCwIcon className={loading ? "animate-spin" : undefined} />
              {loading ? t("Scanning…") : t("Rescan")}
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>{body}</CardContent>
    </Card>
  );
}
