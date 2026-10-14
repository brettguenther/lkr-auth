import http.server
import logging
import os
import secrets
import signal
import socket
import socketserver
import subprocess
import threading
import time
import urllib.parse
import webbrowser
from typing import Optional, TypedDict
from urllib.parse import parse_qs

from lkr_auth.models import LkrAuthConfig
from lkr_auth.types import NewTokenCallback

logger = logging.getLogger(__name__)


def kill_process_on_port(port: int, retries: int = 5, delay: float = 1) -> None:
    """Kill any external process currently using the specified port."""
    port = int(port)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("localhost", port))
        sock.close()
        return
    except socket.error:
        current_pid = os.getpid()
        if os.name == "posix":
            res = subprocess.run(
                ["lsof", "-ti", f"tcp:{port}"],
                capture_output=True,
                text=True,
                check=False,
            )
            for line in res.stdout.splitlines():
                if line.strip().isdigit():
                    pid = int(line.strip())
                    if pid != current_pid:
                        try:
                            os.kill(pid, signal.SIGTERM)
                        except OSError:
                            pass
        elif os.name == "nt":
            res = subprocess.run(
                ["netstat", "-aon"],
                capture_output=True,
                text=True,
                check=False,
            )
            for line in res.stdout.splitlines():
                if f":{port} " in line and "LISTENING" in line:
                    parts = line.split()
                    if parts and parts[-1].isdigit():
                        pid = int(parts[-1])
                        if pid != current_pid:
                            subprocess.run(
                                ["taskkill", "/F", "/PID", str(pid)],
                                capture_output=True,
                                check=False,
                            )

        for _ in range(retries):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("localhost", port))
                sock.close()
                return
            except socket.error:
                time.sleep(delay)
        raise RuntimeError(f"Port {port} is still in use after attempting cleanup.")


class OAuthCallbackHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        """Handle the callback from OAuth authorization"""
        parsed = urllib.parse.urlparse(self.path)
        query_components = parse_qs(parsed.query)
        expected_path = getattr(self.server, "callback_path", "/callback")

        # Ignore unrelated browser requests such as /favicon.ico
        if (
            parsed.path != expected_path
            and "code" not in query_components
            and "error" not in query_components
        ):
            self.send_response(404)
            self.end_headers()
            return

        expected_state = getattr(self.server, "expected_state", None)
        returned_state = query_components.get("state", [None])[0]
        if expected_state and returned_state and returned_state != expected_state:
            self.send_response(400)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b"Invalid OAuth state parameter.")
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return

        if "code" in query_components:
            self.server.auth_code = query_components["code"][0]  # type: ignore
            self.send_response(200)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(
                b"Successfully authenticated to Looker OAuth! You can close this window."
            )
        else:
            self.send_response(400)
            self.send_header("Content-type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b"OAuth authentication failed or was cancelled.")

        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def log_message(self, format, *args):
        """Suppress logging of requests"""
        pass


class OAuthCallbackServer(socketserver.TCPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address,
        callback_path: str = "/callback",
        expected_state: str | None = None,
    ):
        super().__init__(server_address, OAuthCallbackHandler)
        self.auth_code: str | None = None
        self.callback_path = callback_path
        self.expected_state = expected_state


class LoginResponse(TypedDict):
    auth_code: Optional[str]
    code_verifier: Optional[str]


class OAuth2PKCE:
    def __init__(
        self,
        config: LkrAuthConfig,
        new_token_callback: NewTokenCallback,
        *,
        use_production: bool | None = None,
        kill_existing_process: bool = False,
    ):
        from lkr_auth.auth import DbOAuthSession

        self.config = config
        self.use_production = (
            config.use_production if use_production is None else use_production
        )
        self.kill_existing_process = kill_existing_process
        self.auth_code: Optional[str] = None
        self.state = secrets.token_urlsafe(16)
        self.new_token_callback: NewTokenCallback = new_token_callback
        self.auth_session: DbOAuthSession | None = None
        self.server_thread: threading.Thread | None = None
        self.server: OAuthCallbackServer | None = None

        parsed_uri = urllib.parse.urlparse(config.oauth_redirect_uri)
        self.port: int = parsed_uri.port or 8000
        self.callback_path: str = parsed_uri.path or "/callback"

    def cleanup(self):
        """Clean up the server and its thread."""
        if self.server:
            try:
                self.server.shutdown()
            except Exception:
                pass
            try:
                self.server.server_close()
            except Exception:
                pass
            self.server = None
        if self.server_thread:
            self.server_thread.join(timeout=1.0)
            self.server_thread = None

    def initiate_login(
        self, base_url: str, timeout: float | None = 300.0
    ) -> LoginResponse:
        """
        Initiates the OAuth2 PKCE login flow by opening the browser with the authorization URL
        and starting a local server to catch the callback.
        """
        from lkr_auth.auth import get_auth_session

        if self.kill_existing_process:
            kill_process_on_port(self.port)

        server_created = False
        last_exception = None
        for _ in range(20):
            try:
                self.server = OAuthCallbackServer(
                    ("localhost", self.port),
                    callback_path=self.callback_path,
                    expected_state=self.state,
                )
                server_created = True
                break
            except OSError as e:
                if getattr(e, "errno", None) in (48, 98) or "Address already in use" in str(
                    e
                ):
                    last_exception = e
                    time.sleep(1)
                else:
                    raise
        if not server_created or self.server is None:
            logger.error(
                f"Failed to bind to port {self.port} after waiting: {last_exception}"
            )
            raise RuntimeError(
                f"Failed to bind to port {self.port} after waiting: {last_exception}"
            )

        self.server_thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.server_thread.start()

        self.auth_session = get_auth_session(
            self.config,
            base_url,
            self.new_token_callback,
            use_production=self.use_production,
        )
        oauth_url = self.auth_session.create_auth_code_request_url(
            "cors_api", self.state
        )

        webbrowser.open(oauth_url)

        self.server_thread.join(timeout=timeout)
        auth_code = self.server.auth_code
        if self.server_thread.is_alive():
            self.cleanup()
            raise TimeoutError(
                f"Timed out waiting for OAuth callback on port {self.port}."
            )

        return LoginResponse(
            auth_code=auth_code,
            code_verifier=self.auth_session.code_verifier,
        )

    def exchange_code_for_token(self):
        """
        Exchange the authorization code for access and refresh tokens.
        """
        if not self.auth_code:
            raise ValueError(
                "No authorization code available. Must call initiate_login first."
            )
        if not self.auth_session:
            raise ValueError(
                "No auth session available. Must call initiate_login first."
            )
        self.auth_session.redeem_auth_code(
            self.auth_code, self.auth_session.code_verifier
        )
        self.cleanup()
        return self.auth_session.token

    def __del__(self):
        self.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.cleanup()
