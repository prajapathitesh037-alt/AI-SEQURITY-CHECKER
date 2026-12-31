import { useEffect, useState } from "react";
import { ArrowLeft } from "lucide-react";
import { api, getSavedToken, saveToken } from "./api";
import { AegisLogo } from "./components/AegisLogo";
import { HomePage } from "./pages/HomePage";
import { WorkspaceApp } from "./pages/WorkspaceApp";
import type { User } from "./types";

type RoutePath = "/" | "/login" | "/workspace";

function currentRoute(): RoutePath {
  const path = window.location.pathname;
  if (path.startsWith("/workspace")) return "/workspace";
  if (path.startsWith("/login")) return "/login";
  return "/";
}

export function App() {
  const [route, setRoute] = useState<RoutePath>(currentRoute);
  const [user, setUser] = useState<User | null>(null);
  const [authChecking, setAuthChecking] = useState<boolean>(() => Boolean(getSavedToken()));
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function navigate(next: RoutePath) {
    if (window.location.pathname !== next) {
      window.history.pushState(null, "", next);
    }
    setRoute(next);
    window.scrollTo({ top: 0, behavior: "auto" });
  }

  useEffect(() => {
    const onPop = () => setRoute(currentRoute());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    if (!getSavedToken()) {
      setAuthChecking(false);
      return;
    }
    api
      .me()
      .then((u) => setUser(u))
      .catch(() => saveToken(null))
      .finally(() => setAuthChecking(false));
  }, []);

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const resp =
        authMode === "login"
          ? await api.login(username, password)
          : await api.register(username, displayName || username, password);
      saveToken(resp.token);
      setUser(resp.user);
      navigate("/workspace");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleLocalWorkspaceSignIn() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const resp = await api.localWorkspaceLogin();
      saveToken(resp.token);
      setUser(resp.user);
      navigate("/workspace");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Local workspace sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  if (route === "/") {
    return (
      <HomePage
        onEnterWorkspace={() => navigate(user ? "/workspace" : "/login")}
        onSignIn={() => navigate(user ? "/workspace" : "/login")}
      />
    );
  }

  if (route === "/workspace" && user) {
    return (
      <WorkspaceApp
        user={user}
        onBackHome={() => navigate("/")}
        onSignOut={() => {
          saveToken(null);
          setUser(null);
          navigate("/");
        }}
      />
    );
  }

  return (
    <div className="login-page">
      <div className="login-card">
        <button
          className="btn"
          style={{ padding: "5px 10px", fontSize: 12, marginBottom: 18 }}
          onClick={() => navigate("/")}
        >
          <ArrowLeft size={13} /> Back to AegisLab
        </button>

        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
          <AegisLogo size={26} />
          <div>
            <div style={{ fontSize: 18, fontWeight: 600 }}>AegisLab Workspace</div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Security Intelligence. Under Your Control.
            </div>
          </div>
        </div>

        <p style={{ fontSize: 13, color: "var(--text-secondary)", marginBottom: 18 }}>
          {authChecking
            ? "Verifying existing session..."
            : "Sign in to access RepoGuard AI, Remediation HITL, Blue Team Intelligence, and the Learning Academy."}
        </p>

        {errorMsg && <div className="alert-error" style={{ marginBottom: 12 }}>{errorMsg}</div>}

        <form onSubmit={handleAuthSubmit}>
          <div className="field">
            <label>Username</label>
            <input
              className="input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="analyst-handle"
              required
            />
          </div>
          {authMode === "register" && (
            <div className="field">
              <label>Display Name</label>
              <input
                className="input"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Your Name"
              />
            </div>
          )}
          <div className="field">
            <label>Password</label>
            <input
              className="input"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Minimum 8 characters"
              required
            />
          </div>
          <div style={{ display: "flex", gap: 8, marginTop: 14 }}>
            <button className="btn btn-primary" style={{ flex: 1 }} disabled={busy}>
              {authMode === "login" ? "Sign In" : "Create Account"}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => setAuthMode((m) => (m === "login" ? "register" : "login"))}
            >
              {authMode === "login" ? "Register" : "Back to Login"}
            </button>
          </div>
        </form>

        <div style={{ borderTop: "1px solid var(--border-subtle)", margin: "18px 0", paddingTop: 16 }}>
          <button
            className="btn btn-green"
            style={{ width: "100%" }}
            onClick={handleLocalWorkspaceSignIn}
            disabled={busy}
          >
            Open Local Loopback Workspace
          </button>
        </div>

        <div style={{ fontSize: 11.5, color: "var(--text-muted)", textAlign: "center" }}>
          Derivative platform extending BitterSecurity/Decepticon (Apache-2.0). Read-only &amp; defensive by default.
        </div>
      </div>
    </div>
  );
}
