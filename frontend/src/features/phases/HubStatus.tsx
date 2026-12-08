"use client";

import { useEffect, useState } from "react";

interface Health { status: string; mode: string; version: string; services?: Record<string, string> }

/** What the hub says about itself right now: GET /health, proxied at /hub-health. */
export function HubStatus() {
  const [health, setHealth] = useState<Health | null | "down">(null);
  useEffect(() => {
    let live = true;
    fetch("/hub-health")
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then((h: Health) => { if (live) setHealth(h); })
      .catch(() => { if (live) setHealth("down"); });
    return () => { live = false; };
  }, []);
  if (health === null) return <p className="hub-status muted">Asking the hub…</p>;
  if (health === "down") return <p className="hub-status"><span className="dot bad" aria-hidden="true" /> The hub is not reachable right now.</p>;
  const services = health.services ?? { ttp: "stub", ioc: "stub" };
  return (
    <ul className="hub-status" aria-label="Live status of the hub and its services">
      <li><span className={`dot ${health.status === "ok" ? "good" : "bad"}`} aria-hidden="true" /> Hub: {health.status}, {health.mode} mode</li>
      {Object.entries(services).map(([name, state]) => (
        <li key={name}><span className={`dot ${state === "ok" ? "good" : state === "stub" ? "idle" : "bad"}`} aria-hidden="true" /> {name.toUpperCase()} service: {state}</li>
      ))}
    </ul>
  );
}
