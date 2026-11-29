import {
  AlertTriangle,
  CheckCircle2,
  RefreshCw,
  RotateCcw,
  Save,
} from "lucide-react";

import type {
  HTMLAttributes,
  ReactNode,
} from "react";

import Button from "@/components/ui/Button";

import "./SettingsSaveBar.css";


/* =========================================================
   OSHA Console
   Settings Save Bar
   ========================================================= */

export type SettingsSaveBarState =
  | "idle"
  | "dirty"
  | "saving"
  | "saved"
  | "error"
  | "conflict";


export interface SettingsSaveBarProps
  extends Omit<
    HTMLAttributes<HTMLDivElement>,
    "children"
  > {
  dirty?: boolean;

  saving?: boolean;

  saved?: boolean;

  error?: ReactNode;

  conflict?: boolean;

  conflictMessage?: ReactNode;

  message?: ReactNode;

  version?: string | number;

  saveLabel?: string;

  discardLabel?: string;

  disabled?: boolean;

  onSave: () => void;

  onDiscard: () => void;

  className?: string;
}


/* =========================================================
   State
   ========================================================= */

function resolveState({
  conflict,
  error,
  saving,
  saved,
  dirty,
}: Pick<
  SettingsSaveBarProps,
  | "conflict"
  | "error"
  | "saving"
  | "saved"
  | "dirty"
>): SettingsSaveBarState {
  if (conflict) {
    return "conflict";
  }

  if (error) {
    return "error";
  }

  if (saving) {
    return "saving";
  }

  if (saved) {
    return "saved";
  }

  if (dirty) {
    return "dirty";
  }

  return "idle";
}


/* =========================================================
   SettingsSaveBar
   ========================================================= */

export function SettingsSaveBar({
  dirty = false,
  saving = false,
  saved = false,
  error,
  conflict = false,
  conflictMessage,
  message,
  version,
  saveLabel = "Save changes",
  discardLabel = "Discard",
  disabled = false,
  onSave,
  onDiscard,
  className,
  ...barProps
}: SettingsSaveBarProps) {
  const state =
    resolveState({
      conflict,
      error,
      saving,
      saved,
      dirty,
    });


  const classes = [
    "settings-save-bar",
    `settings-save-bar--${state}`,
  ];

  if (disabled) {
    classes.push(
      "settings-save-bar--disabled",
    );
  }

  if (className) {
    classes.push(
      className,
    );
  }


  const canSave =
    dirty &&
    !saving &&
    !conflict &&
    !disabled;

  const canDiscard =
    dirty &&
    !saving &&
    !disabled;


  return (
    <div
      {...barProps}
      className={classes.join(" ")}
      role={
        error || conflict
          ? "alert"
          : "status"
      }
      aria-live="polite"
      aria-atomic="true"
    >
      {/* =================================================
          Status
          ================================================= */}

      <div className="settings-save-bar__status">
        <div
          className="settings-save-bar__status-icon"
          aria-hidden="true"
        >
          {state === "saving" ? (
            <RefreshCw
              size={16}
              strokeWidth={1.8}
            />
          ) : state === "saved" ? (
            <CheckCircle2
              size={16}
              strokeWidth={1.8}
            />
          ) : state === "error" ||
            state === "conflict" ? (
            <AlertTriangle
              size={16}
              strokeWidth={1.8}
            />
          ) : (
            <Save
              size={16}
              strokeWidth={1.8}
            />
          )}
        </div>


        <div className="settings-save-bar__copy">
          <strong>
            {state === "conflict"
              ? "Configuration changed elsewhere"
              : state === "error"
                ? "Settings could not be saved"
                : state === "saving"
                  ? "Saving changes"
                  : state === "saved"
                    ? "Changes saved"
                    : state === "dirty"
                      ? "You have unsaved changes"
                      : "No unsaved changes"}
          </strong>


          <span>
            {state === "conflict"
              ? conflictMessage ??
                "Reload the authoritative configuration before applying additional changes."
              : state === "error"
                ? error
                : message ??
                  (
                    state === "saving"
                      ? "The server is validating and applying this configuration."
                      : state === "saved"
                        ? "The authoritative configuration has been refreshed."
                        : state === "dirty"
                          ? "Review your changes before saving or discard them to restore the last authoritative version."
                          : "This page matches the last authoritative configuration."
                  )}
          </span>


          {version !==
            undefined && (
            <small>
              Configuration version{" "}
              <strong>
                {version}
              </strong>
            </small>
          )}
        </div>
      </div>


      {/* =================================================
          Actions
          ================================================= */}

      <div className="settings-save-bar__actions">
        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={
            !canDiscard
          }
          onClick={
            onDiscard
          }
          leftIcon={
            <RotateCcw
              size={14}
              strokeWidth={1.8}
            />
          }
        >
          {discardLabel}
        </Button>


        <Button
          type="button"
          variant="primary"
          size="sm"
          disabled={
            !canSave
          }
          onClick={
            onSave
          }
          leftIcon={
            saving ? (
              <RefreshCw
                className="settings-save-bar__saving-icon"
                size={14}
                strokeWidth={1.8}
              />
            ) : (
              <Save
                size={14}
                strokeWidth={1.8}
              />
            )
          }
        >
          {saving
            ? "Saving..."
            : saveLabel}
        </Button>
      </div>
    </div>
  );
}


export default SettingsSaveBar;
