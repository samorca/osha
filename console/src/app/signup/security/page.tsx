"use client";

import Link from "../../../../components/landing/Link";

import {
  useState,
} from "react";

import "./security.css";


type SecurityMethod =
  | "passkey"
  | "authenticator";


const recoveryCodePreview = [
  "OSHA-A7K9-P2XM",
  "OSHA-Q4TR-8NLC",
  "OSHA-V6JD-3WFP",
  "OSHA-M8CY-5RKA",
  "OSHA-X2BN-9TLQ",
  "OSHA-H5PW-7DVR",
  "OSHA-C9ZF-4JMS",
  "OSHA-R3LX-6KTY",
] as const;


export default function SecuritySetupPage() {
  const [
    selectedMethod,
    setSelectedMethod,
  ] = useState<SecurityMethod>(
    "passkey"
  );

  const [
    configuring,
    setConfiguring,
  ] = useState(false);

  const [
    passkeyConfigured,
    setPasskeyConfigured,
  ] = useState(false);

  const [
    authenticatorConfigured,
    setAuthenticatorConfigured,
  ] = useState(false);

  const [
    recoveryCodesGenerated,
    setRecoveryCodesGenerated,
  ] = useState(false);

  const [
    recoveryCodesSaved,
    setRecoveryCodesSaved,
  ] = useState(false);

  const [
    message,
    setMessage,
  ] = useState<string | null>(
    null
  );


  const strongAuthenticationConfigured = (
    passkeyConfigured
    || authenticatorConfigured
  );


  async function configurePasskey() {
    setMessage(
      null
    );

    setConfiguring(
      true
    );


    /*
     * Future WebAuthn registration flow:
     *
     * POST /identity/passkeys/registration/options
     *
     *        ↓
     *
     * server creates:
     *
     * - cryptographically random challenge
     * - RP ID and origin policy
     * - user handle
     * - authenticator-selection policy
     *
     *        ↓
     *
     * navigator.credentials.create(...)
     *
     *        ↓
     *
     * POST /identity/passkeys/registration/verify
     *
     *        ↓
     *
     * server validates:
     *
     * - challenge
     * - origin
     * - RP ID hash
     * - client data
     * - authenticator data
     * - attestation policy
     *
     *        ↓
     *
     * store credential ID + public key
     *
     * The authenticator retains the private key.
     */


    try {
      await new Promise(
        (resolve) => {
          window.setTimeout(
            resolve,
            500
          );
        }
      );


      setMessage(
        "Passkey registration is not connected yet. The preview has marked the passkey as configured."
      );

      setPasskeyConfigured(
        true
      );

    } finally {
      setConfiguring(
        false
      );
    }
  }


  async function configureAuthenticator() {
    setMessage(
      null
    );

    setConfiguring(
      true
    );


    /*
     * Future TOTP enrollment:
     *
     * POST /identity/mfa/totp/enrollment
     *
     *        ↓
     *
     * server generates TOTP seed
     *
     *        ↓
     *
     * protected secret store
     *
     *        ↓
     *
     * PostgreSQL receives secret_reference only
     *
     *        ↓
     *
     * user scans provisioning URI / QR code
     *
     *        ↓
     *
     * POST /identity/mfa/totp/verify
     *
     *        ↓
     *
     * method becomes active only after a valid code
     *
     * Never generate the authoritative TOTP seed in
     * browser code.
     */


    try {
      await new Promise(
        (resolve) => {
          window.setTimeout(
            resolve,
            500
          );
        }
      );


      setMessage(
        "Authenticator enrollment is not connected yet. The preview has marked the method as configured."
      );

      setAuthenticatorConfigured(
        true
      );

    } finally {
      setConfiguring(
        false
      );
    }
  }


  async function generateRecoveryCodes() {
    setMessage(
      null
    );

    setConfiguring(
      true
    );


    /*
     * Future recovery-code generation:
     *
     * POST /identity/recovery-codes/generate
     *
     * Server:
     *
     * - generates high-entropy codes
     * - returns raw codes once
     * - stores only one-way hashes
     * - groups codes into a revocable batch
     * - invalidates the previous batch
     * - writes a security event
     *
     * The preview codes below are example display
     * values only. They are not real credentials.
     */


    try {
      await new Promise(
        (resolve) => {
          window.setTimeout(
            resolve,
            350
          );
        }
      );


      setRecoveryCodesGenerated(
        true
      );

      setRecoveryCodesSaved(
        false
      );

      setMessage(
        "Recovery-code generation is not connected yet. Example codes are shown for the interface preview."
      );

    } finally {
      setConfiguring(
        false
      );
    }
  }


  async function copyRecoveryCodes() {
    const value = (
      recoveryCodePreview.join(
        "\n"
      )
    );


    try {
      await navigator.clipboard.writeText(
        value
      );

      setRecoveryCodesSaved(
        true
      );

      setMessage(
        "Example recovery codes copied."
      );

    } catch {
      setMessage(
        "Copy was unavailable. Save the displayed codes manually."
      );
    }
  }


  return (
    <main className="security-setup-page">
      <section className="security-setup-brand-panel">
        <Link
          aria-label="Return to OSHA homepage"
          className="security-setup-brand"
          href="/"
        >
          <span
            aria-hidden="true"
            className="security-setup-brand-mark"
          >
            O
          </span>

          <span className="security-setup-brand-copy">
            <strong>
              OSHA
            </strong>

            <small>
              Security Platform
            </small>
          </span>
        </Link>


        <div className="security-setup-brand-content">
          <div className="security-setup-eyebrow">
            <span aria-hidden="true" />

            OSHA Identity
          </div>


          <h1>
            Protect access to your
            <span>
              {" "}
              security workspace.
            </span>
          </h1>


          <p>
            Add a strong authentication method and
            recovery codes before entering your OSHA
            organization.
          </p>


          <div className="security-setup-progress">
            <ProgressStep
              complete
              number="01"
              title="Account"
              description="Account created"
            />

            <ProgressConnector
              complete
            />

            <ProgressStep
              complete
              number="02"
              title="Verify"
              description="Identity verified"
            />

            <ProgressConnector
              complete
            />

            <ProgressStep
              complete
              number="03"
              title="Organization"
              description="Workspace established"
            />

            <ProgressConnector
              complete
            />

            <ProgressStep
              active
              number="04"
              title="Secure"
              description="Strong authentication"
            />
          </div>


          <div className="security-setup-boundary">
            <div className="security-setup-boundary-header">
              <span>
                Account protection
              </span>

              <strong>
                Defense in depth
              </strong>
            </div>


            <div className="security-setup-boundary-flow">
              <BoundaryNode
                label="Identity"
                value="Account"
              />

              <BoundaryConnector />

              <BoundaryNode
                active
                label="Authentication"
                value="Passkey / MFA"
              />

              <BoundaryConnector />

              <BoundaryNode
                label="Recovery"
                value="Single use"
              />
            </div>
          </div>
        </div>


        <div className="security-setup-brand-footer">
          <Link href="/security">
            Security
          </Link>

          <span aria-hidden="true">
            •
          </span>

          <Link href="/docs">
            Documentation
          </Link>

          <span aria-hidden="true">
            •
          </span>

          <Link href="/login">
            Sign in
          </Link>
        </div>
      </section>


      <section
        aria-labelledby="security-setup-title"
        className="security-setup-content-panel"
      >
        <div className="security-setup-card">
          <Link
            aria-label="Return to OSHA homepage"
            className="security-setup-mobile-brand"
            href="/"
          >
            <span aria-hidden="true">
              O
            </span>

            <strong>
              OSHA
            </strong>
          </Link>


          <header className="security-setup-heading">
            <span>
              Development preview · Final step
            </span>

            <h2 id="security-setup-title">
              Secure your account
            </h2>

            <p>
              Explore passkey and authenticator setup. No real credentials are enrolled.
            </p>
          </header>


          {message ? (
            <div
              aria-live="polite"
              className="security-setup-message"
              role="status"
            >
              <span aria-hidden="true">
                i
              </span>

              <p>
                {message}
              </p>
            </div>
          ) : null}


          <div
            aria-label="Strong authentication method"
            className="security-method-selector"
            role="group"
          >
            <button
              aria-pressed={
                selectedMethod
                === "passkey"
              }
              className={
                selectedMethod
                === "passkey"
                  ? "is-active"
                  : ""
              }
              onClick={() => {
                setSelectedMethod(
                  "passkey"
                );

                setMessage(
                  null
                );
              }}
              type="button"
            >
              <span
                aria-hidden="true"
                className="security-method-icon"
              >
                ◆
              </span>

              <span className="security-method-copy">
                <span className="security-method-title">
                  <strong>
                    Passkey
                  </strong>

                  <small>
                    Recommended
                  </small>
                </span>

                <span>
                  Use Windows Hello, Touch ID, Face ID,
                  a phone, or security key.
                </span>
              </span>

              {passkeyConfigured ? (
                <span className="security-method-complete">
                  ✓
                </span>
              ) : null}
            </button>


            <button
              aria-pressed={
                selectedMethod
                === "authenticator"
              }
              className={
                selectedMethod
                === "authenticator"
                  ? "is-active"
                  : ""
              }
              onClick={() => {
                setSelectedMethod(
                  "authenticator"
                );

                setMessage(
                  null
                );
              }}
              type="button"
            >
              <span
                aria-hidden="true"
                className="security-method-icon"
              >
                6
              </span>

              <span className="security-method-copy">
                <span className="security-method-title">
                  <strong>
                    Authenticator app
                  </strong>

                  <small>
                    TOTP
                  </small>
                </span>

                <span>
                  Use a compatible app to generate
                  time-based verification codes.
                </span>
              </span>

              {authenticatorConfigured ? (
                <span className="security-method-complete">
                  ✓
                </span>
              ) : null}
            </button>
          </div>


          {selectedMethod === "passkey" ? (
            <section className="security-method-panel">
              <div className="security-method-panel-heading">
                <div
                  aria-hidden="true"
                  className="security-method-panel-icon"
                >
                  ◆
                </div>

                <div>
                  <span>
                    Recommended
                  </span>

                  <h3>
                    Set up a passkey
                  </h3>
                </div>
              </div>


              <p>
                Passkeys use public-key cryptography and
                your device&apos;s secure authentication.
                Your private key remains with your
                authenticator.
              </p>


              <div className="security-method-benefits">
                <SecurityBenefit>
                  Resistant to credential phishing
                </SecurityBenefit>

                <SecurityBenefit>
                  No reusable password sent during login
                </SecurityBenefit>

                <SecurityBenefit>
                  Works with supported platform and
                  hardware authenticators
                </SecurityBenefit>
              </div>


              <button
                className="security-method-action"
                disabled={
                  configuring
                  || passkeyConfigured
                }
                onClick={
                  configurePasskey
                }
                type="button"
              >
                {configuring ? (
                  <>
                    <span
                      aria-hidden="true"
                      className="security-setup-spinner"
                    />

                    Starting passkey setup...
                  </>
                ) : passkeyConfigured ? (
                  <>
                    <span aria-hidden="true">
                      ✓
                    </span>

                    Passkey configured
                  </>
                ) : (
                  <>
                    Set up passkey

                    <span aria-hidden="true">
                      →
                    </span>
                  </>
                )}
              </button>
            </section>
          ) : (
            <section className="security-method-panel">
              <div className="security-method-panel-heading">
                <div
                  aria-hidden="true"
                  className="security-method-panel-icon"
                >
                  6
                </div>

                <div>
                  <span>
                    Time-based verification
                  </span>

                  <h3>
                    Set up an authenticator app
                  </h3>
                </div>
              </div>


              <p>
                Use a compatible authenticator application
                to generate a rotating six-digit
                verification code.
              </p>


              <div className="security-authenticator-preview">
                <div
                  aria-hidden="true"
                  className="security-qr-preview"
                >
                  <span />
                  <span />
                  <span />
                  <span />
                  <span />
                  <span />
                  <span />
                  <span />
                  <span />
                </div>

                <div>
                  <strong>
                    Enrollment preview
                  </strong>

                  <p>
                    The production QR code and TOTP seed
                    must be generated by the OSHA Identity
                    backend.
                  </p>
                </div>
              </div>


              <button
                className="security-method-action"
                disabled={
                  configuring
                  || authenticatorConfigured
                }
                onClick={
                  configureAuthenticator
                }
                type="button"
              >
                {configuring ? (
                  <>
                    <span
                      aria-hidden="true"
                      className="security-setup-spinner"
                    />

                    Starting enrollment...
                  </>
                ) : authenticatorConfigured ? (
                  <>
                    <span aria-hidden="true">
                      ✓
                    </span>

                    Authenticator configured
                  </>
                ) : (
                  <>
                    Set up authenticator

                    <span aria-hidden="true">
                      →
                    </span>
                  </>
                )}
              </button>
            </section>
          )}


          <section className="security-recovery-section">
            <div className="security-recovery-heading">
              <div>
                <span>
                  Account recovery
                </span>

                <h3>
                  Recovery codes
                </h3>
              </div>

              {recoveryCodesGenerated ? (
                <span className="security-recovery-status">
                  Generated
                </span>
              ) : null}
            </div>


            <p>
              Recovery codes provide single-use access if
              your primary authentication method is
              unavailable.
            </p>


            {!recoveryCodesGenerated ? (
              <button
                className="security-recovery-generate"
                disabled={
                  configuring
                }
                onClick={
                  generateRecoveryCodes
                }
                type="button"
              >
                Generate recovery codes
              </button>
            ) : (
              <>
                <div className="security-recovery-warning">
                  <span aria-hidden="true">
                    !
                  </span>

                  <p>
                    Save these example codes now. Real
                    recovery codes will be displayed once
                    and cannot be retrieved later.
                  </p>
                </div>


                <div className="security-recovery-codes">
                  {recoveryCodePreview.map(
                    (code) => (
                      <code key={code}>
                        {code}
                      </code>
                    )
                  )}
                </div>


                <button
                  className="security-recovery-copy"
                  onClick={
                    copyRecoveryCodes
                  }
                  type="button"
                >
                  {recoveryCodesSaved
                    ? "Codes copied"
                    : "Copy example codes"}
                </button>


                <label className="security-recovery-confirmation">
                  <input
                    checked={
                      recoveryCodesSaved
                    }
                    onChange={(event) => {
                      setRecoveryCodesSaved(
                        event.target.checked
                      );
                    }}
                    type="checkbox"
                  />

                  <span>
                    I have saved my recovery codes in a
                    secure location.
                  </span>
                </label>
              </>
            )}
          </section>


          <div className="security-setup-summary">
            <SummaryItem
              complete={
                strongAuthenticationConfigured
              }
              label="Strong authentication"
            />

            <SummaryItem
              complete={
                recoveryCodesGenerated
                && recoveryCodesSaved
              }
              label="Recovery codes"
            />
          </div>


          <div className="security-setup-completion">
            <div>
              <strong>
                Development preview
              </strong>

              <p>
                Identity persistence and authentication
                enrollment are not connected yet. Continue
                to preview the OSHA application shell.
              </p>
            </div>


            <Link
              className="security-setup-continue"
              href="/preview"
            >
              Explore sample workspace

              <span aria-hidden="true">
                →
              </span>
            </Link>
          </div>


          <p className="security-setup-skip">
            Need to return later?{" "}

            <Link href="/login">
              Sign out
            </Link>
          </p>
        </div>
      </section>
    </main>
  );
}


type ProgressStepProps = {
  number: string;
  title: string;
  description: string;
  active?: boolean;
  complete?: boolean;
};


function ProgressStep({
  number,
  title,
  description,
  active = false,
  complete = false,
}: ProgressStepProps) {
  return (
    <div
      className={
        [
          "security-setup-progress-step",
          active
            ? "is-active"
            : "",
          complete
            ? "is-complete"
            : "",
        ]
          .filter(Boolean)
          .join(" ")
      }
    >
      <span className="security-setup-progress-number">
        {complete
          ? "✓"
          : number}
      </span>

      <div>
        <strong>
          {title}
        </strong>

        <small>
          {description}
        </small>
      </div>
    </div>
  );
}


type ProgressConnectorProps = {
  complete?: boolean;
};


function ProgressConnector({
  complete = false,
}: ProgressConnectorProps) {
  return (
    <div
      aria-hidden="true"
      className={
        [
          "security-setup-progress-connector",
          complete
            ? "is-complete"
            : "",
        ]
          .filter(Boolean)
          .join(" ")
      }
    >
      <span />
    </div>
  );
}


type BoundaryNodeProps = {
  label: string;
  value: string;
  active?: boolean;
};


function BoundaryNode({
  label,
  value,
  active = false,
}: BoundaryNodeProps) {
  return (
    <div
      className={
        [
          "security-setup-boundary-node",
          active
            ? "is-active"
            : "",
        ]
          .filter(Boolean)
          .join(" ")
      }
    >
      <span>
        {label}
      </span>

      <strong>
        {value}
      </strong>
    </div>
  );
}


function BoundaryConnector() {
  return (
    <div
      aria-hidden="true"
      className="security-setup-boundary-connector"
    >
      <span />
      <strong>
        →
      </strong>
    </div>
  );
}


type SecurityBenefitProps = {
  children: React.ReactNode;
};


function SecurityBenefit({
  children,
}: SecurityBenefitProps) {
  return (
    <div className="security-method-benefit">
      <span aria-hidden="true">
        ✓
      </span>

      <span>
        {children}
      </span>
    </div>
  );
}


type SummaryItemProps = {
  label: string;
  complete: boolean;
};


function SummaryItem({
  label,
  complete,
}: SummaryItemProps) {
  return (
    <div
      className={
        [
          "security-summary-item",
          complete
            ? "is-complete"
            : "",
        ]
          .filter(Boolean)
          .join(" ")
      }
    >
      <span aria-hidden="true">
        {complete
          ? "✓"
          : "○"}
      </span>

      <strong>
        {label}
      </strong>
    </div>
  );
}
