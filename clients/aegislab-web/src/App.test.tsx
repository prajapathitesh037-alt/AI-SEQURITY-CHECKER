import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { App } from "./App";

describe("AegisLab Product Homepage & Workspace Routing", () => {
  beforeEach(() => {
    window.history.pushState(null, "", "/");
    localStorage.clear();
    window.scrollTo = (() => {}) as typeof window.scrollTo;
  });

  afterEach(() => {
    cleanup();
  });

  it("renders editorial hero, navigation, and switches all 10 interactive demo tabs", () => {
    render(<App />);

    const h1 = screen.getByRole("heading", { level: 1 });
    expect(h1.textContent).toMatch(/Security intelligence\./i);
    expect(h1.textContent).toMatch(/Under your command\./i);

    const tabNames = [
      "Overview",
      "RepoGuard",
      "Scope",
      "AI Analysis",
      "Findings",
      "Evidence",
      "Remediation",
      "Blue Team",
      "CVE Intelligence",
      "Reports",
    ];

    for (const name of tabNames) {
      const tab = screen.getByRole("tab", { name });
      fireEvent.click(tab);
      expect(tab.getAttribute("aria-selected")).toBe("true");
    }

    // Verify AI Analysis Hinglish toggle
    fireEvent.click(screen.getByRole("tab", { name: "AI Analysis" }));
    fireEvent.click(screen.getAllByRole("button", { name: "hinglish" })[0]);
    expect(screen.getByText(/LEVEL: BEGINNER · LANGUAGE: HINGLISH/i)).toBeTruthy();
    expect(screen.getAllByText(/User ka input seedha SQL query string mein joda gaya hai/i).length).toBeGreaterThanOrEqual(1);

    // Verify Demo Remediation approval updates simulation state only
    fireEvent.click(screen.getByRole("tab", { name: "Remediation" }));
    fireEvent.click(screen.getByRole("button", { name: /Approve Fix \(Demo State Only\)/i }));
    expect(screen.getByText(/Demo Status: accepted/i)).toBeTruthy();
  });

  it("advances the Guided Product Tour and navigates to Login on Enter Workspace", async () => {
    render(<App />);

    expect(screen.getByText(/Fail-closed authorization before analysis begins/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Next tour step/i }));
    expect(await screen.findByText(/Deterministic static, secret, and dependency inspection/i)).toBeTruthy();

    // Expand an FAQ item
    fireEvent.click(screen.getByRole("button", { name: /How does RepoGuard AI work\?/i }));
    expect(screen.getByText(/RepoGuard AI inspects local repository directories in read-only mode/i)).toBeTruthy();

    // Enter Workspace navigates to login screen
    fireEvent.click(screen.getAllByRole("button", { name: /Enter Workspace/i })[0]);
    expect(screen.getByText(/AegisLab Workspace/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Open Local Loopback Workspace/i })).toBeTruthy();
  });
});
