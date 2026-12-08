"use client";

import { Moon, Sun } from "@phosphor-icons/react";
import { useSyncExternalStore } from "react";

export type ThemeChoice = "dark" | "light";
const KEY = "theme";
const listeners = new Set<() => void>();

function read(): ThemeChoice {
  try {
    const value = localStorage.getItem(KEY);
    return value === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

export function applyTheme(choice: ThemeChoice) {
  const root = document.documentElement;
  root.setAttribute("data-theme", choice);
  try {
    localStorage.setItem(KEY, choice);
  } catch {
    /* storage blocked: the choice still applies to this page view */
  }
  listeners.forEach((l) => l());
}

/** Inline script for <head>: sets data-theme before the first paint (no flash). */
export const THEME_INIT_SCRIPT = `try{var t=localStorage.getItem("${KEY}");document.documentElement.setAttribute("data-theme",t==="dark"?"dark":"light")}catch(e){}`;

const OPTIONS: { value: ThemeChoice; label: string; Icon: typeof Sun }[] = [
  { value: "light", label: "Light", Icon: Sun },
  { value: "dark", label: "Dark", Icon: Moon },
];

export function ThemeToggle() {
  const choice = useSyncExternalStore(
    (cb) => { listeners.add(cb); return () => listeners.delete(cb); },
    read,
    () => "light" as ThemeChoice,
  );
  return (
    <div className="theme-toggle" role="radiogroup" aria-label="Colour theme">
      {OPTIONS.map(({ value, label, Icon }) => (
        <button key={value} type="button" role="radio" aria-checked={choice === value}
          className={choice === value ? "active" : ""} onClick={() => applyTheme(value)} title={`${label} theme`}>
          <Icon aria-hidden="true" weight={choice === value ? "fill" : "regular"} />
          <span className="sr-only">{label}</span>
        </button>
      ))}
    </div>
  );
}
