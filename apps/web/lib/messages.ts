import { ApiError } from "./api";

export type Context = "enrol" | "login" | "approve" | "step_up";

const API_MESSAGES: Record<string, string> = {
  not_signed_in: "You're signed out. Sign in with your passkey.",
  invalid_code: "That enrolment code is wrong, used or expired. Get a new one on the Mac.",
  rate_limited: "Too many attempts. Wait a minute and try again.",
  challenge_invalid: "This request expired. Start again.",
  unknown_credential: "This passkey isn't registered with Orbitloom.",
  revoked_credential: "This passkey has been revoked.",
  invalid_assertion: "The passkey check failed. Make sure Face ID completes, then try again.",
  verification_failed: "The passkey couldn't be verified. Try again.",
  duplicate_credential: "This passkey is already registered. Sign in instead.",
  device_mismatch: "Approve with the same passkey you signed in with.",
  emergency_stop: "The emergency stop is on. Nothing can be approved until it's cleared.",
  already_approved: "This action was already approved.",
  already_consumed: "This approval was already used.",
  denied: "This action was rejected.",
  expired: "This request has expired. Create it again.",
  not_found: "Not found.",
  policy_denied: "This action isn't allowed by the current policy.",
  policy_changed: "The policy changed since this was proposed. Create it again.",
  unknown_action: "Unknown action.",
  invalid_arguments: "Those values aren't valid for this action.",
  invalid_request: "That request wasn't valid.",
  bad_response: "The Mac didn't answer properly. Is Orbitloom running?",
};

export function describeError(err: unknown, context: Context): string {
  if (err instanceof DOMException) {
    switch (err.name) {
      case "NotAllowedError":
        // Decision 0001: in the installed app, iOS reports the duplicate-passkey check
        // as NotAllowedError, so during enrolment it does not necessarily mean "cancelled".
        return context === "enrol"
          ? "No passkey was created. If you already have an Orbitloom passkey on this device, sign in instead. Otherwise try again."
          : "The passkey request was cancelled or timed out.";
      case "InvalidStateError":
        return "A passkey for this account already exists on this device. Sign in instead.";
      case "SecurityError":
        return "This page's address doesn't match the passkey's domain.";
      case "AbortError":
        return "The passkey request was interrupted. Try again.";
    }
  }
  if (err instanceof ApiError) {
    return API_MESSAGES[err.code] ?? `Something went wrong (${err.code}).`;
  }
  return "Something went wrong. Try again.";
}
