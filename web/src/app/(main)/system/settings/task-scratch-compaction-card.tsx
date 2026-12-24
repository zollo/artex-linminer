"use client";

import * as React from "react";

import { HardDriveDownloadIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// TaskScratchCompactionCard controls task_scratch_compaction_days (0 = off, the default). When
// > 0, a background sweeper packages the on-disk working directory of a terminal task idle more
// than N days into a cold zstd tarball and removes the live directory, reclaiming data-volume
// space. The task stays live and visible; its workspace is reassembled byte-for-byte when the
// task is resumed. Lossless and reversible; never touches active, pinned, or already-archived
// tasks. Manager-only, matching the retention-window settings.
export function TaskScratchCompactionCard({ canManage = true }: { canManage?: boolean }) {
  const [days, setDays] = React.useState<string>("");
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const settings = await api.settings();
      if (request !== latestRequest.current) return;
      setDays(String(settings.task_scratch_compaction_days ?? 0));
      setLoaded(true);
    } catch (e) {
      if (request === latestRequest.current) {
        toast.error(t("Failed to load scratch-compaction setting: {error}", { error: (e as Error).message }));
      }
    }
  }, []);

  React.useEffect(() => {
    void refresh();
    return () => {
      latestRequest.current += 1;
    };
  }, [refresh]);

  const save = () => {
    const n = Number.parseInt(days, 10);
    if (!Number.isFinite(n) || n < 0) {
      toast.error(t("Enter a whole number of days (0 disables compaction)."));
      return;
    }
    setSaving(true);
    api
      .setSettings({ task_scratch_compaction_days: n })
      .then((s) => {
        setDays(String(s.task_scratch_compaction_days ?? 0));
        toast.success(
          n > 0
            ? t("Scratch compaction on — terminal tasks idle more than {n} day(s) will be compacted.", { n })
            : t("Scratch compaction off — task workspaces are left on disk."),
        );
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <HardDriveDownloadIcon className="size-4" />
          {t("Task workspace scratch compaction")}
        </CardTitle>
        <CardDescription>
          {t(
            "Reclaim data-volume space by packaging the on-disk working directory of a terminal task idle more than this many days into a compressed cold archive and removing the live copy. The task stays live and visible; its workspace is reassembled automatically when the task is resumed. Lossless and reversible, and never touches active, pinned, or already-archived tasks. 0 disables it.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex items-center gap-2">
          <Input
            type="number"
            min={0}
            className="w-32 font-mono text-sm"
            placeholder="0"
            value={days}
            disabled={!loaded || saving || !canManage}
            onChange={(e) => setDays(e.target.value)}
          />
          <span className="text-muted-foreground text-sm">{t("days")}</span>
          <Button onClick={save} disabled={!loaded || saving || !canManage}>
            {t("Save")}
          </Button>
        </div>
        {!canManage && <p className="text-muted-foreground text-xs">{t("Only a manager can change this setting.")}</p>}
      </CardContent>
    </Card>
  );
}
