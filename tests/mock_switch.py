"""
Pretend switches for testing without real hardware (shared with Switch Port Finder).

    MockCLI      - answers commands the way a switch would
    TelnetSwitch - serves a MockCLI over telnet (username/password prompts)
    SSHSwitch    - serves a MockCLI over SSH (needs paramiko, which netmiko installs)
"""

import re
import socket
import socketserver
import threading

import paramiko


class MockCLI:
    def __init__(self, hostname, outputs, ping_ok=(), start_enabled=True, enable_secret=None,
                 prompt_style="cisco"):
        self.hostname = hostname
        self.outputs = outputs              # {"command": "output"}
        self.ping_ok = set(ping_ok)
        self.prompt_style = prompt_style          # "cisco": HOST#   "aruba": (HOST) #
        self.enabled = start_enabled
        self.enable_secret = enable_secret
        self.awaiting_enable = False
        self.commands = []

    @property
    def prompt(self):
        mark = "#" if self.enabled else ">"
        if self.prompt_style == "aruba":
            return f"({self.hostname}) {mark}"
        return f"{self.hostname}{mark}"

    def handle(self, line):
        """Return the text to send back for one line typed (without the prompt)."""
        cmd = line.strip()
        self.commands.append(cmd)
        if self.awaiting_enable:
            self.awaiting_enable = False
            if cmd == self.enable_secret:
                self.enabled = True
                return ""
            return "% Access denied\n"
        if cmd == "":
            return ""
        if cmd == "enable":
            if self.enable_secret:
                self.awaiting_enable = True
                return "Password: "
            self.enabled = True
            return ""
        if cmd.startswith(("terminal ", "no page", "screen-length")):
            return ""
        if cmd.startswith("ping"):
            ip = next((t for t in cmd.split() if t.count(".") == 3), "")
            if ip in self.ping_ok:
                return ("Type escape sequence to abort.\nSending 2, 100-byte ICMP Echos to "
                        f"{ip}, timeout is 1 seconds:\n!!\nSuccess rate is 100 percent (2/2)\n")
            return ("Type escape sequence to abort.\nSending 2, 100-byte ICMP Echos to "
                    f"{ip}, timeout is 1 seconds:\n..\nSuccess rate is 0 percent (0/2)\n")
        if cmd in self.outputs:
            return self.outputs[cmd].rstrip("\n") + "\n"
        return "                 ^\n% Invalid input detected at '^' marker.\n"


class ConfigCLI(MockCLI):
    """A switch whose running-config really changes. Sections are one level deep, which is all the tests need.

    refuse: {"line": "what it says"}  - a config line it won't take
    ripple: {"line": "other line"}    - taking `line` also removes `other line`
    asks:   {"line": "question"}      - a line that asks yes or no; only y runs it"""

    def __init__(self, hostname, config, vendor="cisco_ios", refuse=None, ripple=None, asks=None, save_says=None,
                 drop_on="", **kw):
        super().__init__(hostname, {}, prompt_style="aruba" if vendor == "aruba_mas" else "cisco", **kw)
        self.vendor, self.refuse, self.ripple, self.asks = vendor, refuse or {}, ripple or {}, asks or {}
        self.save_says, self.drop_on = save_says, drop_on
        self.in_config, self.section, self.question, self.saves = False, None, None, 0
        self.powered = None                                   # the ports (full names) something draws power on, for show power inline
        self.tree = []                                        # [[line, [lines inside]]]
        inside = False
        for raw in config.strip("\n").splitlines():
            text = raw.strip()
            if text in ("!", "exit"):
                inside = False
            elif (raw != text or (inside and vendor == "dell_powerconnect")) and self.tree:
                self.tree[-1][1].append(text)
            else:
                self.tree.append([text, []])
                inside = self._opens(text)
        self.startup = self.show()

    @staticmethod
    def _opens(line):
        return line.startswith(("interface ", "ip access-list ", "line ", "vlan "))

    @property
    def prompt(self):
        if not self.in_config:
            return super().prompt
        mode = "(config-sub)" if self.section else "(config)"
        return f"({self.hostname}) {mode} #" if self.prompt_style == "aruba" else f"{self.hostname}{mode}#"

    def show(self):
        out = []
        for head, kids in self.tree:
            pad = "" if self.vendor == "dell_powerconnect" else " "
            out += [head] + [pad + k for k in kids]
            out += (["exit"] if self.vendor == "dell_powerconnect" else ["!"]) if kids else []
        return "\n".join(out) + "\n"

    def handle(self, line):
        cmd = " ".join(line.split())
        if self.question:
            asked, self.question = self.question, None
            self.commands.append(cmd)
            return self._do(asked) if cmd.lower().startswith("y") else ""
        if not self.enabled or self.awaiting_enable or not cmd:
            return super().handle(line)
        self.commands.append(cmd)
        if cmd in self.asks:
            self.question = cmd
            return self.asks[cmd]
        return self._do(cmd)

    def _do(self, cmd):
        if cmd == self.drop_on:
            self.in_config, self.section = False, None        # the next login starts fresh
            raise ConnectionResetError
        if not self.in_config:
            if cmd == "show power inline" and self.powered is not None:
                off = {h.split()[-1] for h, kids in self.tree if "power inline never" in kids}
                return "Interface Admin  Oper       Power   Device              Class Max\n" + "".join(
                    f"{p.replace('GigabitEthernet', 'Gi'):<9} {'never  off        0.0 ' if p in off else 'auto   on         5.9 '}    n/a                 2     30.0\n"
                    for p in self.powered)
            if cmd in ("configure terminal", "config", "configure term"):
                self.in_config = True
                return "Enter configuration commands, one per line.  End with CNTL/Z.\n"
            if cmd == "show running-config":
                return "Building configuration...\n\nCurrent configuration : 4000 bytes\n!\n" + self.show() + "end\n"
            if cmd in ("write memory", "copy running-config startup-config"):
                if self.save_says:
                    return self.save_says
                self.saves += 1
                self.startup = self.show()
                return "[########################################] 100%\nCopy complete.\n[OK]\n"
            self.commands.pop()
            return super().handle(cmd)
        if cmd == "end":
            self.in_config, self.section = False, None
            return ""
        if cmd == "exit":
            if self.section:
                self.section = None
            else:
                self.in_config = False
            return ""
        if cmd in self.refuse:
            return self.refuse[cmd]
        body = self.section[1] if self.section else None
        if cmd.startswith("no "):
            gone = cmd[3:]
            # Like a real Catalyst: "no access-list 10 permit ..." deletes the whole list, whatever follows the number
            if gone.startswith("access-list "):
                self.tree = [t for t in self.tree if not t[0].startswith(" ".join(gone.split()[:2]) + " ")]
                return ""
            numbered = self.section and self.section[0].split()[-1].isdigit() and self.section[0].startswith("ip access-list")
            for text in [gone] + ([self.ripple[cmd]] if cmd in self.ripple else []):
                if numbered:
                    whole = f"access-list {self.section[0].split()[-1]} {text}"
                    self.tree = [t for t in self.tree if t[0] != whole]
                elif body is not None and text == "switchport trunk allowed vlan":
                    body[:] = [t for t in body if not t.startswith(text)]
                elif body is not None and text in body:
                    body.remove(text)
                else:
                    self.tree = [t for t in self.tree if t[0] != text]
            return ""
        if self._opens(cmd):
            self.section = next((t for t in self.tree if t[0] == cmd), None)
            if not self.section:
                self.section = [cmd, []]
                if not (cmd.startswith("ip access-list") and cmd.split()[-1].isdigit()):
                    self.tree.append(self.section)
            return ""
        if body is not None:
            # A setting with one value: the new one replaces the old
            stem = next((s for s in ("switchport access vlan", "switchport voice vlan", "switchport mode", "description", "power inline",
                                     "switchport trunk native vlan", "switchport trunk allowed vlan")
                         if cmd.startswith(s + " ") and not cmd.startswith(s + " add ")), None)
            if stem:
                body[:] = [t for t in body if not t.startswith(stem + " ")]
            if cmd not in body and cmd != "power inline auto":      # the default isn't shown
                body.append(cmd)
        elif cmd not in [t[0] for t in self.tree]:
            self.tree.append([cmd, []])
        return ""


class MoveCLI(MockCLI):
    """A Catalyst with a running config, a startup config and a flash that tclsh can write to. Its configs are kept as
    text, \x03 for a banner's Ctrl-C (a real one prints it as ^C). Strict like the real one: a typed ? is help, a line
    over 254 characters is cut, and $ [ ] mean something in tclsh unless they're escaped.

    after_copy(text): what the startup config really becomes; drop_on: the command the line drops at (after doing it)."""

    def __init__(self, hostname, config, outputs, tcl=True, after_copy=None, drop_on="", garble="", **kw):
        super().__init__(hostname, outputs, **kw)
        self.running = self.startup = config.strip("\n") + "\n"
        self.flash, self.tcl, self.after_copy, self.drop_on, self.garble = {}, tcl, after_copy, drop_on, garble
        self.in_tcl, self.handles, self.question, self.saves = False, None, None, 0

    @property
    def prompt(self):
        return f"{self.hostname}(tcl)#" if self.in_tcl else super().prompt

    def handle(self, line):
        if self.question:
            todo, self.question = self.question, None
            return todo()
        if self.in_tcl:
            self.commands.append(line)
            return self._tcl(line)
        cmd = " ".join(line.split())
        shown = {"show running-config": ("Building configuration...\n\nCurrent configuration : 4000 bytes\n!\n", self.running),
                 "show startup-config": ("Using 4000 out of 65536 bytes\n!\n", self.startup)}
        if cmd in shown:
            self.commands.append(cmd)
            text = shown[cmd][1]
            if cmd == "show startup-config" and self.saves:        # it names a certificate's file, not its text
                text = re.sub(r"(certificate self-signed 01)\n[^!]*?quit\n", r"\1 nvram:IOS-Self-Sig#1.cer\n", text)
            return shown[cmd][0] + text.replace("\x03", "^C")
        if cmd == "tclsh":
            self.commands.append(cmd)
            if not self.tcl:
                return "           ^\n% Invalid input detected at '^' marker.\n"
            self.in_tcl = True
            return ""
        if cmd == "write memory":
            self.commands.append(cmd)
            self.saves += 1
            self.startup = self.running
            return "Building configuration...\n[OK]\n"
        if cmd.startswith("more flash:"):
            self.commands.append(cmd)
            return self.flash.get(cmd[11:], "%Error opening flash: (No such file)\n")
        if cmd.startswith("delete /force flash:"):
            self.commands.append(cmd)
            self.flash.pop(cmd[20:], None)
            return ""
        if cmd.startswith("copy flash:") and cmd.endswith(" startup-config"):
            self.commands.append(cmd)
            self.question = lambda: self._copy(cmd.split()[1][6:], cmd)
            return "Destination filename [startup-config]? "
        return super().handle(line)

    def _copy(self, name, cmd):
        text = self.flash[name]
        self.startup = self.after_copy(text) if self.after_copy else text
        if cmd == self.drop_on:
            raise ConnectionResetError
        return "[OK]\n4000 bytes copied in 0.9 secs (4444 bytes/sec)\n"

    def _tcl(self, line):
        if "?" in line:
            return "% Unrecognized command\n"
        line = line[:254]
        if line == "tclquit":
            self.in_tcl = False
            return ""
        m = re.fullmatch(r'set f \[open "flash:([\w.-]+)" w\+\]', line)
        if m:
            self.handles = m.group(1)
            self.flash[self.handles] = ""
            return "file0\n"
        if line == "close $f":
            self.handles = None
            return ""
        m = re.fullmatch(r'puts (-nonewline )?\$f "((?:[^"\\$\[\]]|\\.)*)"', line)
        if not m or not self.handles:
            return 'can\'t read "f": no such variable\n' if not self.handles else "missing close-brace or quote\n"
        text = re.sub(r"\\([0-7]{1,3})|\\(.)", lambda g: chr(int(g.group(1), 8)) if g.group(1) else g.group(2), m.group(2))
        if self.garble and self.garble in text:
            text = text.replace(self.garble, "")
        self.flash[self.handles] += text + ("" if m.group(1) else "\n")
        return ""


class _Lines:
    """Turns a stream of bytes into typed lines (handles \\r\\n, \\r\\0 and telnet IAC)."""

    def __init__(self):
        self.buf = b""

    def feed(self, data):
        out = bytearray()
        i = 0
        while i < len(data):
            b = data[i]
            if b == 255 and i + 1 < len(data):          # IAC
                cmd = data[i + 1]
                i += 3 if cmd in (251, 252, 253, 254) else 2
                continue
            out.append(b)
            i += 1
        self.buf += bytes(out)
        self.buf = self.buf.replace(b"\r\n", b"\n").replace(b"\r\x00", b"\n").replace(b"\r", b"\n")
        lines = []
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            lines.append(line.decode(errors="ignore"))
        return lines


def _serve_shell(send, recv, cli, after_login=""):
    send(after_login + "\r\n" + cli.prompt)
    lines = _Lines()
    while True:
        data = recv()
        if not data:
            return
        for line in lines.feed(data):
            send(line + "\r\n")                          # echo, like a real switch
            if line.strip() in ("exit", "logout", "quit") and not getattr(cli, "in_config", False):
                return
            try:
                out = cli.handle(line)
            except ConnectionResetError:                 # a ConfigCLI told to drop the line here
                return
            if out.endswith("Password: ") or getattr(cli, "question", None):
                send(out)
                continue
            send(out.replace("\n", "\r\n") + cli.prompt)


class TelnetSwitch:
    def __init__(self, cli, username, password, port=0, user_prompt="Username: "):
        self.cli, self.username, self.password = cli, username, password
        self.user_prompt = user_prompt         # Aruba: "User: ", Dell PowerConnect: "User Name:"
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                sock = self.request
                def send(s):
                    try:
                        sock.sendall(s.encode())
                    except OSError:
                        pass
                recv = lambda: sock.recv(4096)
                lines = _Lines()

                def read_line():
                    while True:
                        data = recv()
                        if not data:
                            return None
                        got = lines.feed(data)
                        got = [g for g in got if g.strip()] or got
                        if got and got[0].strip():
                            return got[0].strip()

                send("\r\n\r\nUser Access Verification\r\n\r\n" + outer.user_prompt)
                user = read_line()
                send("Password: ")
                pwd = read_line()
                if user != outer.username or pwd != outer.password:
                    send("\r\n% Login invalid\r\n\r\n" + outer.user_prompt)
                    return
                _serve_shell(send, recv, outer.cli)

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class SSHSwitch:
    _host_key = None

    def __init__(self, cli, username, password, port=0):
        if SSHSwitch._host_key is None:
            SSHSwitch._host_key = paramiko.RSAKey.generate(2048)
        self.cli, self.username, self.password = cli, username, password
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(10)
        self.port = self.sock.getsockname()[1]
        self.running = True
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while self.running:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._session, args=(client,), daemon=True).start()

    def _session(self, client):
        outer = self

        class Server(paramiko.ServerInterface):
            def __init__(self):
                self.shell = threading.Event()

            def check_auth_password(self, username, password):
                ok = username == outer.username and password == outer.password
                return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

            def get_allowed_auths(self, username):
                return "password"

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED if kind == "session" else \
                    paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

            def check_channel_pty_request(self, *args):
                return True

            def check_channel_shell_request(self, channel):
                self.shell.set()
                return True

        transport = paramiko.Transport(client)
        transport.add_server_key(SSHSwitch._host_key)
        server = Server()
        try:
            transport.start_server(server=server)
            chan = transport.accept(20)
            if chan is None or not server.shell.wait(10):
                return
            _serve_shell(lambda s: chan.sendall(s.encode()), lambda: chan.recv(4096), outer.cli)
            chan.close()
        except Exception:
            pass
        finally:
            transport.close()

    def stop(self):
        self.running = False
        self.sock.close()
