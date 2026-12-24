"use client";

import * as React from "react";

import { VenetianMaskIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// DeceptionDetectionCard toggles decoy / deception detection (deception_detection_enabled,
// off by default). When on, operators can surface hosts whose verified findings confirm
// mutually-exclusive backend families (a honeypot tell) as a triage signal — it annotates
// for review and never changes or suppresses a finding. The switch gates the on-demand
// deception pass and the suspects / per-finding read endpoints. Read per request, so a
// change applies immediately.
export function DeceptionDetectionCard() {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [saving, setSaving] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const settings = await api.settings();
      if (request !== latestRequest.current) return;
      setEnabled(Boolean(settings.deception_detection_enabled));
    } catch (e) {
      if (request === latestRequest.current) {
        setEnabled(null);
        toast.error(t("Failed to load deception-detection setting: {error}", { error: (e as Error).message }));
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
      .setSettings({ deception_detection_enabled: v })
      .then((s) => {
        setEnabled(Boolean(s.deception_detection_enabled));
        toast.success(
          v
            ? t("Deception detection on — hosts with contradictory backend families are flagged for review.")
            : t("Deception detection off — decoy signals are no longer computed."),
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
          <VenetianMaskIcon className="size-4" />
          {t("Decoy / deception detection")}
        </CardTitle>
        <CardDescription>
          {t(
            "Flags a host whose verified findings confirm mutually-exclusive backend families (for example two incompatible database engines or operating systems — a honeypot tell) as a review signal. Annotates for review and never suppresses or down-ranks a finding. Off by default; reading the signals is never gated.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="deception-detection-enabled" className="font-normal text-muted-foreground text-sm">
            {t("Allow deception detection")}
          </Label>
          <Switch
            id="deception-detection-enabled"
            checked={enabled ?? false}
            disabled={!loaded || saving}
            onCheckedChange={toggleEnabled}
          />
        </div>
      </CardContent>
    </Card>
  );
}
