"use client";

import * as React from "react";

import { FilterIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// QuarantineExtractorCard toggles the quarantine scope extractor (quarantine_extractor_enabled,
// off by default). When on, a target host the agent derives from untrusted (retrieved / target)
// data must cite its source text; a tool-less extractor re-derives scope candidates through a
// deterministic validator and the request is honored only if the proposed host matches an
// accepted candidate — it can only narrow a derived target, never widen it (fail-closed). The
// switch also exposes the extractor eval endpoint. Read per request, so a change applies
// immediately; off is byte-for-byte the prior behavior.
export function QuarantineExtractorCard() {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [saving, setSaving] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const settings = await api.settings();
      if (request !== latestRequest.current) return;
      setEnabled(Boolean(settings.quarantine_extractor_enabled));
    } catch (e) {
      if (request === latestRequest.current) {
        setEnabled(null);
        toast.error(t("Failed to load quarantine-extractor setting: {error}", { error: (e as Error).message }));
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
      .setSettings({ quarantine_extractor_enabled: v })
      .then((s) => {
        setEnabled(Boolean(s.quarantine_extractor_enabled));
        toast.success(
          v
            ? t("Quarantine extractor on — a data-derived scope target must be substantiated by cited evidence.")
            : t("Quarantine extractor off — network scope derivation returns to the prior behavior."),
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
          <FilterIcon className="size-4" />
          {t("Quarantine scope extractor")}
        </CardTitle>
        <CardDescription>
          {t(
            "When the agent derives a network-scope target from untrusted (retrieved or target) data, requires it to cite the exact source text and re-derives the candidate through a deterministic validator (parse-or-reject, relation recomputed, evidence span must be a literal substring). Can only narrow a data-derived target, never widen it, and fails closed. Off by default; off leaves scope derivation unchanged.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="quarantine-extractor-enabled" className="font-normal text-muted-foreground text-sm">
            {t("Allow quarantine extraction")}
          </Label>
          <Switch
            id="quarantine-extractor-enabled"
            checked={enabled ?? false}
            disabled={!loaded || saving}
            onCheckedChange={toggleEnabled}
          />
        </div>
      </CardContent>
    </Card>
  );
}
