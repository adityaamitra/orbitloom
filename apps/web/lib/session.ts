"use client";

import { useEffect, useState } from "react";
import { ApiError, api } from "./api";

export type SessionInfo = { user_id: string; credential_id: string; expires_at: string };
export type SessionState =
  | { status: "loading" }
  | { status: "signed_out" }
  | { status: "signed_in"; session: SessionInfo }
  | { status: "error"; error: unknown };

export function useSession(): SessionState {
  const [state, setState] = useState<SessionState>({ status: "loading" });
  useEffect(() => {
    let live = true;
    api<SessionInfo>("/auth/session")
      .then((session) => live && setState({ status: "signed_in", session }))
      .catch((error) => {
        if (!live) return;
        if (error instanceof ApiError && error.status === 401) setState({ status: "signed_out" });
        else setState({ status: "error", error });
      });
    return () => {
      live = false;
    };
  }, []);
  return state;
}
