import { useState } from "react";
import { motion } from "motion/react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { TOUR_STEPS } from "../data/demoWorkspace";

export function GuidedTourSection() {
  const [activeIdx, setActiveIdx] = useState(0);
  const active = TOUR_STEPS[activeIdx];
  const progressPct = Math.round(((activeIdx + 1) / TOUR_STEPS.length) * 100);

  return (
    <section className="site-section" id="product-tour">
      <div className="section-eyebrow">Guided Workflow</div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: 16, marginBottom: 28 }}>
        <div>
          <h2 style={{ fontSize: "clamp(26px, 3.2vw, 38px)", margin: "0 0 8px", letterSpacing: "-0.02em" }}>
            From discovery to remediation.
          </h2>
          <p style={{ margin: 0, color: "var(--text-secondary)", maxWidth: 620 }}>
            Every finding moves through an auditable seven-stage security engineering workflow under human control.
          </p>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <button
            className="btn"
            onClick={() => setActiveIdx((i) => Math.max(0, i - 1))}
            disabled={activeIdx === 0}
            aria-label="Previous tour step"
          >
            <ChevronLeft size={15} /> Prev
          </button>
          <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", minWidth: 56, textAlign: "center" }}>
            {active.step} / 0{TOUR_STEPS.length}
          </span>
          <button
            className="btn btn-primary"
            onClick={() => setActiveIdx((i) => Math.min(TOUR_STEPS.length - 1, i + 1))}
            disabled={activeIdx === TOUR_STEPS.length - 1}
            aria-label="Next tour step"
          >
            Next <ChevronRight size={15} />
          </button>
        </div>
      </div>

      <div style={{ height: 3, background: "var(--bg-elevated)", marginBottom: 24, overflow: "hidden" }}>
        <div style={{ width: `${progressPct}%`, height: "100%", background: "var(--accent)", transition: "width 220ms ease" }} />
      </div>

      <div className="split-tour">
        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          {TOUR_STEPS.map((st, idx) => (
            <button
              key={st.step}
              className={`tour-step-btn ${idx === activeIdx ? "active" : ""}`}
              onClick={() => setActiveIdx(idx)}
            >
              <span className="mono" style={{ color: idx === activeIdx ? "var(--accent)" : "var(--text-muted)", fontSize: 12 }}>
                {st.step}
              </span>
              <span>{st.title}</span>
            </button>
          ))}
        </div>

        <motion.div
          key={active.step}
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.16 }}
          className="workbench-frame"
        >
          <div className="terminal-bar">
            <span>{active.previewTitle}</span>
            <span className="pill pill-info">STEP {active.step}</span>
          </div>
          <div className="workbench-body">
            <h3 style={{ margin: "0 0 8px", fontSize: 19, fontWeight: 600 }}>{active.heading}</h3>
            <p style={{ margin: "0 0 18px", color: "var(--text-secondary)", fontSize: 14.5 }}>{active.summary}</p>
            <pre className="code-block">{active.lines.join("\n")}</pre>
          </div>
        </motion.div>
      </div>
    </section>
  );
}
