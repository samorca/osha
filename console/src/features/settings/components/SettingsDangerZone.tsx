import {
  AlertOctagon,
  LoaderCircle,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";

import {
  useEffect,
  useId,
  useState,
} from "react";

import type {
  HTMLAttributes,
  ReactNode,
} from "react";

import Button from "@/components/ui/Button";

import "./SettingsDangerZone.css";


/* =========================================================
   OSHA Console
   Settings Danger Zone
   ========================================================= */

export interface SettingsDangerZoneProps
  extends Omit<
    HTMLAttributes<HTMLDivElement>,
    "title" | "children"
  > {
  title: ReactNode;

  description: ReactNode;

  actionLabel: string;

  children?: ReactNode;

  /*
   * When provided, the operator must enter this exact phrase
   * before the destructive action can execute.
   *
   * Examples:
   *
   * DISCONNECT
   * REVOKE CLIENT
   * DELETE WEBHOOK
   * RESET SETTINGS
   */
  confirmationPhrase?: string;

  confirmationLabel?: string;

  confirmationDescription?: ReactNode;

  executing?: boolean;

  disabled?: boolean;

  error?: ReactNode;

  onConfirm: () => void;

  className?: string;
}


/* =========================================================
   SettingsDangerZone
   ========================================================= */

export function SettingsDangerZone({
  title,
  description,
  actionLabel,
  children,
  confirmationPhrase,
  confirmationLabel = "Confirmation",
  confirmationDescription,
  executing = false,
  disabled = false,
  error,
  onConfirm,
  className,
  ...dangerProps
}: SettingsDangerZoneProps) {
  const generatedId =
    useId();

  const inputId =
    `settings-danger-zone-${generatedId}`;

  const descriptionId =
    `${inputId}-description`;

  const errorId =
    error
      ? `${inputId}-error`
      : undefined;


  const [
    armed,
    setArmed,
  ] = useState(false);

  const [
    confirmation,
    setConfirmation,
  ] = useState("");


  /*
   * Clear confirmation state whenever the confirmation
   * surface is closed. This prevents a previous phrase from
   * remaining armed if the operator opens it again.
   */
  useEffect(() => {
    if (!armed) {
      setConfirmation("");
    }
  }, [armed]);


  const phraseRequired =
    Boolean(
      confirmationPhrase,
    );


  const phraseMatches =
    !phraseRequired ||
    confirmation ===
      confirmationPhrase;


  const canConfirm =
    armed &&
    phraseMatches &&
    !executing &&
    !disabled;


  const classes = [
    "settings-danger-zone",
  ];

  if (armed) {
    classes.push(
      "settings-danger-zone--armed",
    );
  }

  if (executing) {
    classes.push(
      "settings-danger-zone--executing",
    );
  }

  if (disabled) {
    classes.push(
      "settings-danger-zone--disabled",
    );
  }

  if (error) {
    classes.push(
      "settings-danger-zone--error",
    );
  }

  if (className) {
    classes.push(
      className,
    );
  }


  function handleCancel() {
    if (executing) {
      return;
    }

    setArmed(false);
  }


  function handleConfirm() {
    if (!canConfirm) {
      return;
    }

    onConfirm();
  }


  return (
    <div
      {...dangerProps}
      className={classes.join(" ")}
      aria-disabled={
        disabled
          ? true
          : undefined
      }
    >
      {/* =================================================
          Header
          ================================================= */}

      <div className="settings-danger-zone__header">
        <div className="settings-danger-zone__heading">
          <div
            className="settings-danger-zone__icon"
            aria-hidden="true"
          >
            <AlertOctagon
              size={17}
              strokeWidth={1.8}
            />
          </div>

          <div className="settings-danger-zone__heading-copy">
            <h2>
              {title}
            </h2>

            <div className="settings-danger-zone__description">
              {description}
            </div>
          </div>
        </div>


        {!armed && (
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={
              disabled ||
              executing
            }
            onClick={() =>
              setArmed(true)
            }
            leftIcon={
              <Trash2
                size={14}
                strokeWidth={1.8}
              />
            }
          >
            {actionLabel}
          </Button>
        )}
      </div>


      {/* =================================================
          Additional Context
          ================================================= */}

      {children && (
        <div className="settings-danger-zone__body">
          {children}
        </div>
      )}


      {/* =================================================
          Confirmation
          ================================================= */}

      {armed && (
        <div className="settings-danger-zone__confirmation">
          <div className="settings-danger-zone__confirmation-heading">
            <ShieldAlert
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <div>
              <strong>
                Confirm destructive action
              </strong>

              <span>
                {confirmationDescription ??
                  (
                    phraseRequired
                      ? (
                        <>
                          Enter{" "}
                          <code>
                            {confirmationPhrase}
                          </code>
                          {" "}
                          exactly to continue.
                        </>
                      )
                      : "Review the impact carefully before continuing."
                  )}
              </span>
            </div>
          </div>


          {phraseRequired && (
            <div className="settings-danger-zone__field">
              <label
                htmlFor={inputId}
              >
                {confirmationLabel}
              </label>

              <input
                id={inputId}
                type="text"
                value={confirmation}
                disabled={
                  executing ||
                  disabled
                }
                autoComplete="off"
                spellCheck={false}
                aria-describedby={[
                  descriptionId,
                  errorId,
                ]
                  .filter(Boolean)
                  .join(" ") || undefined}
                aria-invalid={
                  error
                    ? true
                    : undefined
                }
                onChange={(event) =>
                  setConfirmation(
                    event.target.value,
                  )
                }
              />

              <span
                id={descriptionId}
                className="settings-danger-zone__field-description"
              >
                Confirmation is case-sensitive.
              </span>
            </div>
          )}


          {error && (
            <div
              id={errorId}
              className="settings-danger-zone__error"
              role="alert"
            >
              <AlertOctagon
                size={14}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                {error}
              </span>
            </div>
          )}


          <div className="settings-danger-zone__actions">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={
                executing
              }
              onClick={
                handleCancel
              }
              leftIcon={
                <X
                  size={14}
                  strokeWidth={1.8}
                />
              }
            >
              Cancel
            </Button>


            <Button
              type="button"
              variant="primary"
              size="sm"
              disabled={
                !canConfirm
              }
              onClick={
                handleConfirm
              }
              leftIcon={
                executing ? (
                  <LoaderCircle
                    className="settings-danger-zone__spinner"
                    size={14}
                    strokeWidth={1.8}
                  />
                ) : (
                  <AlertOctagon
                    size={14}
                    strokeWidth={1.8}
                  />
                )
              }
            >
              {executing
                ? "Processing..."
                : actionLabel}
            </Button>
          </div>
        </div>
      )}


      {/* =================================================
          Boundary Notice
          ================================================= */}

      <div className="settings-danger-zone__boundary">
        <ShieldAlert
          size={13}
          strokeWidth={1.8}
          aria-hidden="true"
        />

        <span>
          Confirmation in this interface does not authorize the action. The server must independently verify the operator, permission, resource state, current configuration version, and destructive-operation policy before applying it.
        </span>
      </div>
    </div>
  );
}


export default SettingsDangerZone;
