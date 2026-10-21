import shlex


# Neither helper returns its argument unquoted, so neither result is tainted,
# though a call passes its arguments through by Opengrep's default.
def fixed_command(host):
    print("pinging", host)
    return "uptime"


def quoted_command(host):
    return "ping -c 1 " + shlex.quote(host)
