"use client";

import * as React from "react";

import { FileArchiveIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// LLMBlockZstdCard toggles app-side zstd compaction of the content-addressed block store
// (llm_block_zstd_enabled, off by default). When on, a background sweeper zstd-compacts aged
// raw blocks in place — only when zstd is strictly smaller, so a block is never inflated —
// reclaiming a further ~1.4-1.6x over the TOAST-LZ4 the raw blocks already get. Content
// addressing is on the raw chunk, so dedup and GC are unaffected; the sweeper runs off the
// write path and the reader decodes transparently, so record reads and cold archives stay
// byte-identical. Builds on block dedup (Phase D); only blocks that pass exist to compact.
// Storage-efficiency Phase C.
export function LLMBlockZstdCard({ canManage = true }: { canManage?: boolean }) {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [saving, setSaving] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const settings = await api.settings();
      if (request !== latestRequest.current) return;
      setEnabled(Boolean(settings.llm_block_zstd_enabled));
    } catch (e) {
      if (request === latestRequest.current) {
        setEnabled(null);
        toast.error(t("Failed to load block-zstd setting: {error}", { error: (e as Error).message }));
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
      .setSettings({ llm_block_zstd_enabled: v })
      .then((s) => {
        setEnabled(Boolean(s.llm_block_zstd_enabled));
        toast.success(
          v
            ? t("Block zstd on — the sweeper will zstd-compact aged raw blocks where it shrinks them.")
            : t("Block zstd off — no new blocks are compacted; already-compacted blocks read back unchanged."),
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
          <FileArchiveIcon className="size-4" />
          {t("LLM block zstd compaction")}
        </CardTitle>
        <CardDescription>
          {t(
            "A background sweeper zstd-compacts aged deduplicated LLM payload blocks in place, reclaiming a further ~1.4-1.6x over the LZ4 the blocks already get — only where zstd is strictly smaller, so a block is never inflated. Content addressing is unchanged, so deduplication and reclaim are unaffected; it runs off the write path and the reader decodes transparently, so record reads and cold archives stay byte-identical. Builds on block deduplication. Off by default; off leaves storage behavior unchanged.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="llm-block-zstd-enabled" className="font-normal text-muted-foreground text-sm">
            {t("Compress LLM payload blocks with zstd")}
          </Label>
          <Switch
            id="llm-block-zstd-enabled"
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
