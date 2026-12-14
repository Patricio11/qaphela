"use client";

import { Moon, Sun } from "lucide-react";
import { useSyncExternalStore } from "react";
import { Button } from "@/components/ui/button";

type Theme = "light" | "dark";
const KEY = "qaphela-theme";
const listeners = new Set<() => void>();

function current(): Theme {
  return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

function setTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme;
  try {
    localStorage.setItem(KEY, theme);
  } catch {
    // Storage blocked: the choice lasts for this page only.
  }
  for (const listener of listeners) listener();
}

export function ThemeSwitch({ showLabel = false }: { showLabel?: boolean }) {
  // The server cannot know the stored theme; it renders the light label and the client corrects it.
  const theme = useSyncExternalStore<Theme>(subscribe, current, () => "light");
  const next: Theme = theme === "dark" ? "light" : "dark";
  const label = `Switch to ${next} theme`;
  return (
    <Button
      variant="ghost"
      size={showLabel ? "md" : "icon"}
      aria-label={label}
      title={label}
      onClick={() => setTheme(next)}
      suppressHydrationWarning
    >
      {theme === "dark" ? <Sun size={18} strokeWidth={1.5} /> : <Moon size={18} strokeWidth={1.5} />}
      {showLabel ? <span suppressHydrationWarning>{label}</span> : null}
    </Button>
  );
}

/** Runs before first paint, from <head>, so neither the theme nor the rail width flashes. */
export const SHELL_INIT_SCRIPT = `(function(){var d=document.documentElement;try{d.dataset.theme=localStorage.getItem("${KEY}")==="dark"?"dark":"light";if(localStorage.getItem("qaphela-rail")==="collapsed")d.dataset.rail="collapsed"}catch(e){d.dataset.theme="light"}})()`;
