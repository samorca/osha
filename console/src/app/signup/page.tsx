"use client";

import type {
  FormEvent,
} from "react";

import {
  useState,
} from "react";

import Link from "../../../components/landing/Link";
import { useNavigate } from "react-router-dom";

import "./signup.css";


type PasswordRequirement = {
  label: string;
  valid: boolean;
};


export default function SignupPage() {
  const navigate = useNavigate();
  const [
    displayName,
    setDisplayName,
  ] = useState("");

  const [
    email,
    setEmail,
  ] = useState("");

  const [
    username,
    setUsername,
  ] = useState("");

  const [
    password,
    setPassword,
  ] = useState("");

  const [
    confirmPassword,
    setConfirmPassword,
  ] = useState("");

  const [
    showPassword,
    setShowPassword,
  ] = useState(false);

  const [
    submitting,
    setSubmitting,
  ] = useState(false);

  const [
    message,
    setMessage,
  ] = useState<string | null>(
    null
  );


  const passwordRequirements:
    PasswordRequirement[] = [
      {
        label:
          "At least 12 characters",
        valid:
          password.length >= 12,
      },
      {
        label:
          "Passwords match",
        valid:
          password.length > 0
          && password
          === confirmPassword,
      },
  ];


  const passwordReady = (
    passwordRequirements.every(
      (requirement) =>
        requirement.valid
    )
  );


  async function handleSubmit(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    setMessage(null);


    if (!passwordReady) {
      setMessage(
        "Please complete the password requirements."
      );

      return;
    }


    setSubmitting(true);


    /*
     * Future OSHA Identity registration:
     *
     * POST /identity/registration
     *
     * {
     *   display_name,
     *   email,
     *   username,
     *   password
     * }
     *
     *        ↓
     *
     * normalize identity fields
     *
     *        ↓
     *
     * verify uniqueness
     *
     *        ↓
     *
     * hash password with Argon2id
     *
     *        ↓
     *
     * create pending user
     *
     *        ↓
     *
     * send email verification
     *
     *        ↓
     *
     * redirect:
     *
     * /signup/verify-email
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


      navigate("/signup/verify-email");

    } finally {
      setSubmitting(false);
    }
  }


  return (
    <main className="signup-page">
      <section className="signup-brand-panel">
        <div className="signup-brand-content">
          <div className="signup-brand-eyebrow">
            <span
              aria-hidden="true"
            />

            Create your workspace
          </div>


          <h1>
            Start building a clearer
            <span>
              {" "}
              security picture.
            </span>
          </h1>


          <p>
            Create your OSHA account, verify your
            identity, establish your organization,
            and begin bringing security operations
            into one workspace.
          </p>


          <div className="signup-journey">
            <JourneyStep
              active
              number="01"
              title="Create account"
              description="Create your OSHA identity."
            />

            <JourneyConnector />

            <JourneyStep
              number="02"
              title="Verify identity"
              description="Verify your email address."
            />

            <JourneyConnector />

            <JourneyStep
              number="03"
              title="Organization"
              description="Create or join a workspace."
            />

            <JourneyConnector />

            <JourneyStep
              number="04"
              title="Secure account"
              description="Add a passkey or MFA."
            />
          </div>
        </div>


      </section>


      <section
        aria-labelledby="signup-title"
        className="signup-form-panel"
      >
        <div className="signup-card">
          <header className="signup-heading">
            <span>
              Get started
            </span>

            <h2 id="signup-title">
              Create your account
            </h2>

            <p>
              Development preview only. Use sample values, not real credentials.
              No account will be created.{" "}
              <Link href="/signup/verify-email">Tour onboarding without filling out the form</Link>.
            </p>
          </header>


          {message ? (
            <div
              aria-live="polite"
              className="signup-message"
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


          <form
            className="signup-form"
            onSubmit={handleSubmit}
          >
            <label
              className="signup-field"
              htmlFor="signup-name"
            >
              <span>
                Full name
              </span>

              <input
                autoComplete="name"
                id="signup-name"
                name="display_name"
                onChange={(event) => {
                  setDisplayName(
                    event.target.value
                  );
                }}
                placeholder="Alice Smith"
                required
                type="text"
                value={displayName}
              />
            </label>


            <label
              className="signup-field"
              htmlFor="signup-email"
            >
              <span>
                Work email
              </span>

              <input
                autoCapitalize="none"
                autoComplete="email"
                autoCorrect="off"
                id="signup-email"
                name="email"
                onChange={(event) => {
                  setEmail(
                    event.target.value
                  );
                }}
                placeholder="alice@company.com"
                required
                spellCheck={false}
                type="email"
                value={email}
              />
            </label>


            <label
              className="signup-field"
              htmlFor="signup-username"
            >
              <span>
                Username
              </span>

              <input
                autoCapitalize="none"
                autoComplete="username"
                autoCorrect="off"
                id="signup-username"
                maxLength={100}
                minLength={3}
                name="username"
                onChange={(event) => {
                  setUsername(
                    event.target.value
                  );
                }}
                placeholder="alice.smith"
                required
                spellCheck={false}
                type="text"
                value={username}
              />

              <small>
                Use 3–100 characters. Your
                username will identify your OSHA
                account.
              </small>
            </label>


            <label
              className="signup-field"
              htmlFor="signup-password"
            >
              <span>
                Password
              </span>

              <span className="signup-password-control">
                <input
                  autoComplete="new-password"
                  id="signup-password"
                  maxLength={128}
                  minLength={12}
                  name="password"
                  onChange={(event) => {
                    setPassword(
                      event.target.value
                    );
                  }}
                  placeholder="Create a password"
                  required
                  type={
                    showPassword
                      ? "text"
                      : "password"
                  }
                  value={password}
                />

                <button
                  aria-label={
                    showPassword
                      ? "Hide passwords"
                      : "Show passwords"
                  }
                  onClick={() => {
                    setShowPassword(
                      (current) =>
                        !current
                    );
                  }}
                  type="button"
                >
                  {showPassword
                    ? "Hide"
                    : "Show"}
                </button>
              </span>
            </label>


            <label
              className="signup-field"
              htmlFor="signup-confirm-password"
            >
              <span>
                Confirm password
              </span>

              <input
                autoComplete="new-password"
                id="signup-confirm-password"
                maxLength={128}
                minLength={12}
                name="confirm_password"
                onChange={(event) => {
                  setConfirmPassword(
                    event.target.value
                  );
                }}
                placeholder="Enter your password again"
                required
                type={
                  showPassword
                    ? "text"
                    : "password"
                }
                value={confirmPassword}
              />
            </label>


            <div className="signup-password-requirements">
              {passwordRequirements.map(
                (
                  requirement
                ) => (
                  <div
                    className={
                      requirement.valid
                        ? "is-valid"
                        : ""
                    }
                    key={
                      requirement.label
                    }
                  >
                    <span
                      aria-hidden="true"
                    >
                      {requirement.valid
                        ? "✓"
                        : "○"}
                    </span>

                    <span>
                      {
                        requirement.label
                      }
                    </span>
                  </div>
                )
              )}
            </div>


            <label className="signup-agreement">
              <input
                name="agreement"
                required
                type="checkbox"
              />

              <span>
                I understand this is a demonstration, not an account registration.
              </span>
            </label>


            <button
              className="signup-submit"
              disabled={submitting}
              type="submit"
            >
              {submitting ? (
                <>
                  <span
                    aria-hidden="true"
                    className="signup-spinner"
                  />

                  Creating account...
                </>
              ) : (
                <>
                  Create account

                  <span aria-hidden="true">
                    →
                  </span>
                </>
              )}
            </button>
          </form>


          <div className="signup-login">
            <span>
              Already have an account?
            </span>

            <Link href="/login">
              Sign in
            </Link>
          </div>


          <div className="signup-security-note">
            <span aria-hidden="true">
              ◇
            </span>

            <p>
              Passwords will be protected using
              OSHA Identity&apos;s secure credential
              storage when account registration is
              connected.
            </p>
          </div>
        </div>
      </section>
    </main>
  );
}


type JourneyStepProps = {
  number: string;
  title: string;
  description: string;
  active?: boolean;
};


function JourneyStep({
  number,
  title,
  description,
  active = false,
}: JourneyStepProps) {
  return (
    <div
      className={
        [
          "signup-journey-step",
          active
            ? "is-active"
            : "",
        ]
          .filter(Boolean)
          .join(" ")
      }
    >
      <span className="signup-journey-number">
        {number}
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


function JourneyConnector() {
  return (
    <div
      aria-hidden="true"
      className="signup-journey-connector"
    >
      <span />
    </div>
  );
}
