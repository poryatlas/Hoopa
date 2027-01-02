"""Release build tags and native, offline companion compatibility checks."""
import json
import subprocess
import sys


TAGS = (
    "ts_omit_serve,ts_omit_ssh,ts_omit_webclient,ts_omit_drive,ts_omit_taildrop,"
    "ts_omit_useexitnode,ts_omit_advertiseexitnode,ts_omit_exitnodehealth,ts_omit_useroutes,"
    "ts_omit_advertiseroutes,ts_omit_logtail,ts_omit_netlog,ts_omit_useproxy"
)
CAPABILITIES = [
    "bounded_heartbeat", "clock_policy_v2", "disco_ping", "https_gate", "ipn_watch", "netcheck",
    "netstack_only", "peer_relay", "peer_tcp", "services", "tcp_gate",
]


def check(plugin, platform, revision=None, cli=None):
    def run(*args):
        return subprocess.check_output(args, text=True, timeout=15).strip()

    if run(plugin, "--protocol") != "2":
        raise SystemExit("hoopa-ring IPC protocol mismatch")
    metadata = json.loads(run(plugin, "--version", "--json"))
    expected = dict(name="hoopa-ring", platform=platform, version="0.2.3",
                    protocol_version=2, upstream="v1.106.8", go="go1.27.4",
                    build_tags=TAGS, capabilities=CAPABILITIES)
    if revision:
        expected["revision"] = revision
    for field, value in expected.items():
        if metadata.get(field) != value:
            raise SystemExit(f"hoopa-ring {field} mismatch")
    if cli and json.loads(run(cli, "--version", "--json"))["data"]["version"] != metadata["version"]:
        raise SystemExit("CLI and companion versions differ")


if __name__ == "__main__":
    if sys.argv[1:] == ["--tags"]:
        print(TAGS)
    else:
        check(*sys.argv[1:])
