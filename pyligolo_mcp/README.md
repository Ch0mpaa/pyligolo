# pyligolo-mcp

MCP server wrapping pyligolo + ligolo-ng operator glue.

## Tools

| Tool | Purpose |
|---|---|
| `ligolo_agent_script(proxy_endpoint, ignore_cert=True)` | Print a one-liner to deploy the pyligolo agent on a victim via RCE. |
| `ligolo_preflight(pivot_subnet)` | **BEFORE** the tun: refuse if any tailscale peer `AllowedIPs` overlap the planned pivot subnet. |
| `ligolo_route_sanity(target, expect_iface="ligolo")` | **AFTER** the tun: `ip route get` must resolve to the ligolo tun, not `tailscale0`. |
| `ligolo_detect_proxy()` | Locate the stock `ligolo-proxy` Go binary. |
| `ligolo_connect_test(proxy_endpoint, timeout=5)` | Smoke test: run pyligolo locally against a proxy. |

## Install

```bash
pip install git+https://github.com/Ch0mpaa/pyligolo#subdirectory=pyligolo_mcp
```

## Register with your MCP host

```json
{
  "mcpServers": {
    "pyligolo": {
      "command": "pyligolo-mcp"
    }
  }
}
```

## Design

The *proxy* is the stock Go binary — this MCP doesn't try to script its TUI.
Instead it owns the two things that actually need automation on the operator
side:

1. **Agent delivery** — generate the exact command to run on the victim.
2. **Tailscale-safe routing** — pre-flight and post-flight checks so a
   tailscale-advertised subnet never silently hijacks the pivot route.

See the top-level [README](../README.md) for when to prefer pyligolo over the
stock Go agent (pure-python environments, AV-blocked binaries, etc.).
