import React, { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { LangMode, TooltipInfo } from "./i18n";

interface HintTooltipProps {
  tip: TooltipInfo;
  langMode: LangMode;
  children: React.ReactElement;
  className?: string;
}

export function HintTooltip({ tip, langMode, children, className }: HintTooltipProps) {
  const triggerRef = useRef<HTMLSpanElement | null>(null);
  const timerRef = useRef<number | null>(null);
  const [visible, setVisible] = useState(false);
  const [pos, setPos] = useState<{ top: number; left: number; above: boolean }>({
    top: 0,
    left: 0,
    above: false,
  });

  const updatePosition = useCallback(() => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const tooltipW = 320;
    const tooltipH = langMode === "bi" ? 132 : 84;
    const margin = 12;

    let left = rect.left + rect.width / 2 - tooltipW / 2;
    left = Math.max(margin, Math.min(window.innerWidth - tooltipW - margin, left));

    const spaceBelow = window.innerHeight - rect.bottom;
    const above = spaceBelow < tooltipH + 16 && rect.top > tooltipH + 16;
    const top = above ? rect.top - 10 : rect.bottom + 10;

    setPos({ top, left, above });
  }, [langMode]);

  const handleEnter = () => {
    if (timerRef.current) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => {
      updatePosition();
      setVisible(true);
    }, 120);
  };

  const handleLeave = () => {
    if (timerRef.current) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    setVisible(false);
  };

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    };
  }, []);

  return (
    <span
      ref={triggerRef}
      className={className ?? "hint-trigger"}
      onMouseEnter={handleEnter}
      onMouseLeave={handleLeave}
      onMouseDown={handleLeave}
      onFocus={handleEnter}
      onBlur={handleLeave}
    >
      {children}
      {visible &&
        createPortal(
          <div
            className={`hint-tooltip ${pos.above ? "hint-above" : "hint-below"}`}
            style={{ top: pos.top, left: pos.left }}
            role="tooltip"
          >
            {langMode !== "ar" && (
              <div className="hint-section" dir="ltr">
                <div className="hint-title">{tip.title.en}</div>
                <div className="hint-desc">{tip.desc.en}</div>
              </div>
            )}
            {langMode === "bi" && <div className="hint-divider" />}
            {langMode !== "en" && (
              <div className="hint-section hint-ar" dir="rtl">
                <div className="hint-title">{tip.title.ar}</div>
                <div className="hint-desc">{tip.desc.ar}</div>
              </div>
            )}
          </div>,
          document.body
        )}
    </span>
  );
}
