"use client";

import Link from "next/link";

import {
  useEffect,
  useState,
} from "react";

import "./verify-email.css";


const RESEND_COOLDOWN_SECONDS = 60;


export default function VerifyEmailPage() {
  const [
    email,
    setEmail,
  ] = useState(
    "alice@company.com"
  );

  const [
    cooldown,
    setCooldown,
  ] = useState(
    RESEND_COOLDOWN_SECONDS
  );

  const [
    resending,
    setResending,
  ] = useState(false);

  const [
    message,
    setMessage,
  ] = useState<string | null>(
    null
  );


  useEffect(() => {
    if (cooldown <= 0) {
      return;
    }

    const timer = window.setInterval(
      () => {
        setCooldown(
          (current) =>
            Math.max(
              0,
              current - 1
            )
        );
      },
      1000
    );

    return () => {
      window.clearInterval(
        timer
      );
    };
  }, [cooldown]);


  async function handleResend() {
    if (
      cooldown > 0
      || resending
    ) {
      return;
    }

    setMessage(null);
    setResending(true);

    /*
     * Future API:
     *
     * POST /identity/email-verification/resend
     *
     * Server requirements:
     *
     * - authenticated/pending registration context
     * - rate limiting
     * - generic external response
     * - cryptographically random verification token
     * - store only token hash
     * - short/controlled expiration
     * - invalidate or supersede older verification links
     * - audit the resend operation
     *
     * Never let the browser choose the verification
     * token.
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

      setMessage(
        "Email verification is not connected yet."
      );

      setCooldown(
        RESEND_COOLDOWN_SECONDS
      );
    } finally {
      setResending(false);
    }
  }


  return (
    <main className="verify-page">
      <section className="verify-brand-panel">
        <Link
          aria-label="Return to OSHA homepage"
          className="verify-brand"
          href="/"
        >
          <span
            aria-hidden="true"
            className="verify-brand-mark"
          >
            O
          </span>

          <span className="verify-brand-copy">
            <strong>
              OSHA
            </strong>

            <small>
              Security Platform
            </small>
          </span>
        </Link>


        <div className="verify-brand-content">
          <div className="verify-eyebrow">
            <span aria-hidden="true" />
            OSHA Identity
          </div>

          <h1>
            One more step before
            <span>
              {" "}
              your workspace.
            </span>
          </h1>

          <p>
            Verify your email address so OSHA can
            establish your account identity before
            organization access and stronger
            authentication are configured.
          </p>


          <div className="verify-progress">
            <ProgressStep
              complete
              number="01"
              title="Account"
              description="Account details received"
            />

            <ProgressConnector
              complete
            />

            <ProgressStep
              active
              number="02"
              title="Verify"
              description="Confirm your email"
            />

            <ProgressConnector />

            <ProgressStep
              number="03"
              title="Organization"
              description="Set up your workspace"
            />

            <ProgressConnector />

            <ProgressStep
              number="04"
              title="Secure"
              description="Add passkey or MFA"
            />
          </div>
        </div>


        <div className="verify-brand-footer">
          <Link href="/security">
            Security
          </Link>

          <span aria-hidden="true">
            •
          </span>

          <Link href="/privacy">
            Privacy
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
        aria-labelledby="verify-title"
        className="verify-content-panel"
      >
        <div className="verify-card">
          <Link
            aria-label="Return to OSHA homepage"
            className="verify-mobile-brand"
            href="/"
          >
            <span aria-hidden="true">
              O
            </span>

            <strong>
              OSHA
            </strong>
          </Link>


          <div
            aria-hidden="true"
            className="verify-email-icon"
          >
            <div className="verify-envelope">
              <span />
            </div>

            <div className="verify-email-check">
              ✓
            </div>
          </div>


          <header className="verify-heading">
            <span>
              Check your inbox
            </span>

            <h2 id="verify-title">
              Verify your email
            </h2>

            <p>
              We&apos;ll send a verification link to:
            </p>

            <strong>
              {email}
            </strong>
          </header>


          <div className="verify-instructions">
            <Instruction
              number="1"
              title="Open the verification email"
            >
              Look for a message from OSHA Identity
              in your inbox.
            </Instruction>

            <Instruction
              number="2"
              title="Select the verification link"
            >
              The link confirms that you control this
              email address.
            </Instruction>

            <Instruction
              number="3"
              title="Continue onboarding"
            >
              After verification, continue to your
              organization and account security setup.
            </Instruction>
          </div>


          {message ? (
            <div
              aria-live="polite"
              className="verify-message"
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


          <div className="verify-actions">
            <button
              className="verify-resend"
              disabled={
                cooldown > 0
                || resending
              }
              onClick={
                handleResend
              }
              type="button"
            >
              {resending
                ? "Sending..."
                : cooldown > 0
                  ? `Resend in ${cooldown}s`
                  : "Resend verification email"}
            </button>


            <Link
              className="verify-change-email"
              href="/signup"
            >
              Change email address
            </Link>
          </div>


          <div className="verify-divider">
            <span>
              Development preview
            </span>
          </div>


          <div className="verify-development">
            <p>
              Email delivery is not connected yet.
              During development, continue to the next
              onboarding screen manually.
            </p>

            <Link
              href="/signup/organization"
            >
              Continue onboarding

              <span aria-hidden="true">
                →
              </span>
            </Link>
          </div>


          <div className="verify-help">
            <span>
              Didn&apos;t receive the email?
            </span>

            <ul>
              <li>
                Check your spam or junk folder.
              </li>

              <li>
                Confirm that the email address is
                correct.
              </li>

              <li>
                Wait a moment before requesting
                another message.
              </li>
            </ul>
          </div>


          <p className="verify-account-link">
            Already verified?{" "}

            <Link href="/login">
              Sign in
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
          "verify-progress-step",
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
      <span className="verify-progress-number">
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
          "verify-progress-connector",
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


type InstructionProps = {
  number: string;
  title: string;
  children: React.ReactNode;
};


function Instruction({
  number,
  title,
  children,
}: InstructionProps) {
  return (
    <div className="verify-instruction">
      <span className="verify-instruction-number">
        {number}
      </span>

      <div>
        <strong>
          {title}
        </strong>

        <p>
          {children}
        </p>
      </div>
    </div>
  );
}
