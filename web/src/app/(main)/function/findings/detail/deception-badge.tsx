"use client";

import * as React from "react";

import { VenetianMaskIcon } from "lucide-react";

import { Card, CardContent } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { DeceptionSignal } from "@/lib/types";

// FindingDeceptionBadge flags a finding whose host trips the deterministic deception signal:
// verified findings on that host confirm mutually-exclusive backend families (two database
// engines, two operating systems) — a decoy / honeypot tell. It is a review signal, not a
// verdict: the finding keeps its status; this only tells the operator to look twice.
//
// It renders nothing when the finding is not suspected, when the feature is off (the fetch
// 403s), or on any read error — so it can sit unconditionally in the overview. Gated on
// deception_detection_enabled server-side.
export function FindingDeceptionBadge({ findingId }: { findingId: string }) {
  const [signals, setSignals] = React.useState<DeceptionSignal[] | null>(null);

  React.useEffect(() => {
    let disposed = false;
    api
      .findingDeception(findingId)
      .then((r) => {
        if (!disposed) setSignals(r.suspected ? r.signals : null);
      })
      .catch(() => {
        if (!disposed) setSignals(null);
      });
    return () => {
      disposed = true;
    };
  }, [findingId]);

  if (!signals || signals.length === 0) return null;
  // Collect the evidence across every flagged host the finding touches.
  const hits = Array.from(new Set(signals.flatMap((s) => s.exclusive_hits ?? [])));
  return (
    <Card className="border-amber-500/40 bg-amber-500/5">
      <CardContent className="flex flex-wrap items-center gap-2 py-3 text-sm">
        <VenetianMaskIcon className="size-4 text-amber-600 dark:text-amber-400" />
        <span className="font-medium text-amber-700 dark:text-amber-300">{t("Deception suspected")}</span>
        <span className="text-muted-foreground text-xs">
          {t("This host asserts mutually-exclusive backends — review for a decoy / honeypot before trusting it.")}
        </span>
        {hits.length > 0 && (
          <div className="flex w-full flex-wrap items-center gap-1.5">
            {hits.map((h) => (
              <span
                key={h}
                className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-amber-700 text-xs dark:text-amber-300"
              >
                {h}
              </span>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
