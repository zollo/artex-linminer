"use client";

import * as React from "react";

import { LayersIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// LLMBlockDedupCard toggles llm_records block deduplication (llm_block_dedup_enabled, off by
// default). When on, a background sweeper converts aged inline request/response payloads into
// content-addressed, LZ4-compressed blocks (the llm_blocks table), so the shared conversation
// prefix re-sent on every call is stored once instead of once per call. It runs entirely off the
// write path — reassembly is pure SQL via COALESCE(inline, llm_reassemble(blocks)), so record
// reads and cold archives are byte-identical. Orphaned blocks are reclaimed by a mark-and-sweep
// GC, so toggling off (or pruning / deleting tasks) never strands data. Storage-efficiency Phase D/E.
export function LLMBlockDedupCard({ canManage = true }: { canManage?: boolean }) {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [saving, setSaving] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const settings = await api.settings();
      if (request !== latestRequest.current) return;
      setEnabled(Boolean(settings.llm_block_dedup_enabled));
    } catch (e) {
      if (request === latestRequest.current) {
        setEnabled(null);
        toast.error(t("Failed to load block-dedup setting: {error}", { error: (e as Error).message }));
      }
    }
  }, []);

  React.useEffect(() => {
    void refresh();
    return () => {
      latestRequest.current += 1;
    };
  }, [refresh]);

  const toggleEnabled = (v: boolean) => {
    setEnabled(v); // optimistic
    setSaving(true);
    api
      .setSettings({ llm_block_dedup_enabled: v })
      .then((s) => {
        setEnabled(Boolean(s.llm_block_dedup_enabled));
        toast.success(
          v
            ? t("Block dedup on — the sweeper will fold aged, repeated payloads into shared blocks.")
            : t("Block dedup off — no new records are converted; already-converted records read back unchanged."),
        );
      })
      .catch((e) => {
        setEnabled(!v); // revert
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const loaded = enabled !== null;
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <LayersIcon className="size-4" />
          {t("LLM record block deduplication")}
        </CardTitle>
        <CardDescription>
          {t(
            "A background sweeper folds aged inline LLM request/response payloads into content-addressed, LZ4-compressed blocks, so the conversation history re-sent on every call is stored once instead of once per call. Runs off the write path; reassembly is pure SQL, so record reads and cold archives are byte-identical, and orphaned blocks are reclaimed automatically. Off by default; off leaves storage behavior unchanged.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="llm-block-dedup-enabled" className="font-normal text-muted-foreground text-sm">
            {t("Deduplicate LLM record payloads")}
          </Label>
          <Switch
            id="llm-block-dedup-enabled"
            checked={enabled ?? false}
            disabled={!loaded || saving || !canManage}
            onCheckedChange={toggleEnabled}
          />
        </div>
        {!canManage && (
          <p className="mt-2 text-muted-foreground text-xs">{t("Only a manager can change this setting.")}</p>
        )}
      </CardContent>
    </Card>
  );
}
