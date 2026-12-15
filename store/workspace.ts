"use client";

import { create } from "zustand";
import type { EvidenceEnvelope, Policy, VaultKey, Algorithm } from "@/lib/types";

export interface WorkspaceSnapshot {
  token: string;
  keyInput: string;
  policy: Policy | null;
  policies: Policy[];
  evidence: EvidenceEnvelope[];
  vault: VaultKey[];
  maxBytes: number;
  clockSkew: number;
  defaultAlgorithms: Algorithm[];
}

interface WorkspaceState {
  token: string;
  keyInput: string;
  policy: Policy | null;
  policies: Policy[];
  evidence: EvidenceEnvelope[];
  vault: VaultKey[];
  maxBytes: number;
  clockSkew: number;
  defaultAlgorithms: Algorithm[];
  theme: "dark" | "light";
  setToken: (token: string) => void;
  setKeyInput: (key: string) => void;
  setPolicy: (policy: Policy) => void;
  selectPolicy: (id: string) => void;
  addEvidence: (entry: EvidenceEnvelope) => void;
  addVaultKey: (entry: VaultKey) => void;
  removeVaultKey: (id: string) => void;
  setMaxBytes: (value: number) => void;
  setClockSkew: (value: number) => void;
  setDefaultAlgorithms: (value: Algorithm[]) => void;
  hydrate: (snapshot: WorkspaceSnapshot) => void;
  toggleTheme: () => void;
  clear: () => void;
}

export const useWorkspace = create<WorkspaceState>((set, get) => ({
  token: "",
  keyInput: "",
  policy: null,
  policies: [],
  evidence: [],
  vault: [],
  maxBytes: 16_384,
  clockSkew: 60,
  defaultAlgorithms: ["HS256", "RS256"],
  theme: "dark",
  setToken: (token) => set({ token }),
  setKeyInput: (keyInput) => set({ keyInput }),
  setPolicy: (policy) => set((state) => ({
    policies: [...state.policies.filter((item) => item.id !== policy.id), policy],
    policy,
  })),
  selectPolicy: (id) => set({ policy: get().policies.find((policy) => policy.id === id) ?? null }),
  addEvidence: (entry) => set((state) => ({ evidence: [entry, ...state.evidence] })),
  addVaultKey: (entry) => set((state) => ({ vault: [entry, ...state.vault] })),
  removeVaultKey: (id) => set((state) => ({ vault: state.vault.filter((entry) => entry.id !== id) })),
  setMaxBytes: (maxBytes) => set({ maxBytes }),
  setClockSkew: (clockSkew) => set({ clockSkew }),
  setDefaultAlgorithms: (defaultAlgorithms) => set({ defaultAlgorithms }),
  hydrate: (snapshot) => set(snapshot),
  toggleTheme: () => set((state) => ({ theme: state.theme === "dark" ? "light" : "dark" })),
  clear: () => set({ token: "", keyInput: "" }),
}));
