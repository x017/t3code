import { useAtomValue } from "@effect/atom-react";
import { useGT } from "gt-react";
import { useEffect, useState } from "react";

import { serverEnvironment } from "~/environments/runtime";
import { useAtomCommand } from "~/state/use-atom-command";
import { Input } from "../ui/input";
import { SettingsRow, SettingsSection } from "./settingsLayout";

export function OutboundProxySettings() {
  const gt = useGT();
  const settings = useAtomValue(serverEnvironment.settings);
  const updateSettings = useAtomCommand(serverEnvironment.updateSettings, "outbound proxy update");

  const [proxyUrl, setProxyUrl] = useState(settings.outboundProxyUrl);
  const [proxyBypass, setProxyBypass] = useState(settings.outboundProxyBypass);

  useEffect(() => {
    setProxyUrl(settings.outboundProxyUrl);
  }, [settings.outboundProxyUrl]);

  useEffect(() => {
    setProxyBypass(settings.outboundProxyBypass);
  }, [settings.outboundProxyBypass]);

  const commitProxyUrl = () => {
    const trimmed = proxyUrl.trim();
    if (trimmed === settings.outboundProxyUrl) return;
    void updateSettings({ outboundProxyUrl: trimmed });
  };

  const commitProxyBypass = () => {
    const trimmed = proxyBypass.trim();
    if (trimmed === settings.outboundProxyBypass) return;
    void updateSettings({ outboundProxyBypass: trimmed });
  };

  return (
    <SettingsSection
      id="outbound-proxy"
      title={gt`Outbound Proxy`}
      description={gt`Route server HTTP requests through a SOCKS5, SOCKS5h, SOCKS4, SOCKS4a, HTTP, or HTTPS proxy.`}
    >
      <SettingsRow
        title={gt`Proxy URL`}
        description={gt`Leave blank to use system environment variables (HTTPS_PROXY, HTTP_PROXY, ALL_PROXY).`}
        align="start"
      >
        <Input
          className="w-full max-w-sm font-mono text-xs"
          placeholder="socks5://127.0.0.1:1080"
          value={proxyUrl}
          onChange={(event) => setProxyUrl(event.target.value)}
          onBlur={commitProxyUrl}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.currentTarget.blur();
            }
          }}
        />
      </SettingsRow>
      <SettingsRow
        title={gt`Bypass list (NO_PROXY)`}
        description={gt`Comma-separated hostnames, domain suffixes, or host:port entries that bypass the proxy.`}
        align="start"
      >
        <Input
          className="w-full max-w-sm font-mono text-xs"
          placeholder="localhost,127.0.0.1,.internal.local"
          value={proxyBypass}
          onChange={(event) => setProxyBypass(event.target.value)}
          onBlur={commitProxyBypass}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.currentTarget.blur();
            }
          }}
        />
      </SettingsRow>
    </SettingsSection>
  );
}
