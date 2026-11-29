"use client";

import {
  Link,
  Navigate,
  useLocation,
  useNavigate,
} from "react-router-dom";
import {
  FormEvent,
  useState,
} from "react";

import {
  ROUTES,
} from "@/app/routes";
import {
  useConsolePreview,
} from "@/context/ConsolePreviewContext";

import "./login.css";


export default function LoginPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const {
    previewAccessGranted,
    enterPreview,
  } = useConsolePreview();

  const [
    showPassword,
    setShowPassword,
  ] = useState(false);

  const [
    error,
    setError,
  ] = useState<string | null>(
    null
  );


  const loginState =
    location.state as {
      from?: {
        pathname?: string;
        search?: string;
        hash?: string;
      };
    } | null;
  const requestedPath = loginState?.from?.pathname;
  const redirectTo = requestedPath &&
    requestedPath !== ROUTES.login &&
    requestedPath.startsWith("/") &&
    !requestedPath.startsWith("//")
    ? `${requestedPath}${loginState?.from?.search ?? ""}${loginState?.from?.hash ?? ""}`
    : ROUTES.app.root;

  if (previewAccessGranted) {
    return (
      <Navigate
        to={redirectTo}
        replace
      />
    );
  }


  function handleSubmit(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();
    setError(null);
    enterPreview();
    navigate(redirectTo, {
      replace: true,
    });
  }


  function handlePasskeyLogin() {
    setError(
      "Passkey authentication is not connected yet."
    );

    /*
     * Future WebAuthn flow:
     *
     * POST /identity/passkeys/authentication/options
     *       ↓
     * navigator.credentials.get(...)
     *       ↓
     * POST /identity/passkeys/authentication/verify
     *       ↓
     * session created
     */
  }


  return (
    <main className="login-page">
      <section
        aria-label="OSHA Security Platform"
        className="login-brand-panel"
      >
        <div className="login-brand-content">
          <div className="login-brand-eyebrow">
            <span
              aria-hidden="true"
              className="login-brand-status"
            />

            OSHA Identity
          </div>


          <h1>
            Secure access to your
            <span>
              {" "}
              security operations.
            </span>
          </h1>


          <p>
            Sign in to review findings, investigate
            exposure, manage incidents, and access your
            organization&apos;s security workspace.
          </p>


          <div className="login-brand-features">
            <SecurityFeature>
              Tenant-aware access
            </SecurityFeature>

            <SecurityFeature>
              Role-based authorization
            </SecurityFeature>

            <SecurityFeature>
              Passkey and MFA ready
            </SecurityFeature>
          </div>


          <div className="login-brand-visual">
            <div className="login-security-card">
              <div className="login-security-card-header">
                <div>
                  <span>
                    Security session
                  </span>

                  <strong>
                    Protected access
                  </strong>
                </div>

                <span className="login-security-status">
                  <span aria-hidden="true" />
                  Secure
                </span>
              </div>


              <div className="login-security-path">
                <SecurityNode
                  icon="◎"
                  label="Identity"
                />

                <SecurityConnector />

                <SecurityNode
                  active
                  icon="✓"
                  label="Verify"
                />

                <SecurityConnector />

                <SecurityNode
                  icon="◇"
                  label="Workspace"
                />
              </div>


              <div className="login-security-details">
                <div>
                  <span>
                    Authentication
                  </span>

                  <strong>
                    Password / Passkey
                  </strong>
                </div>

                <div>
                  <span>
                    Authorization
                  </span>

                  <strong>
                    Roles + permissions
                  </strong>
                </div>
              </div>
            </div>
          </div>
        </div>


      </section>


      <section
        aria-labelledby="login-title"
        className="login-form-panel"
      >
        <div className="login-card">
          <div className="login-heading">
            <span className="login-heading-kicker">
              Welcome back
            </span>

            <h2 id="login-title">
              Sign in to OSHA
            </h2>

            <p>
              Enter your account information to access
              your security workspace.
            </p>
          </div>

          <div
            className="login-alert"
            role="note"
          >
            Preview only: credentials are not verified or sent
            anywhere. Submitting opens the console interface.
          </div>

          {error ? (
            <div
              aria-live="polite"
              className="login-alert"
              role="status"
            >
              <span
                aria-hidden="true"
                className="login-alert-icon"
              >
                i
              </span>

              <span>
                {error}
              </span>
            </div>
          ) : null}


          <form
            className="login-form"
            onSubmit={handleSubmit}
          >
            <label
              className="login-field"
              htmlFor="login-identifier"
            >
              <span>
                Email or username
              </span>

              <input
                autoCapitalize="none"
                autoComplete="username"
                autoCorrect="off"
                id="login-identifier"
                name="identifier"
                placeholder="alice@example.com"
                required
                spellCheck={false}
                type="text"
              />
            </label>


            <label
              className="login-field"
              htmlFor="login-password"
            >
              <span className="login-password-heading">
                <span>
                  Password
                </span>

                <Link to="/forgot-password">
                  Forgot password?
                </Link>
              </span>


              <span className="login-password-control">
                <input
                  autoComplete="current-password"
                  id="login-password"
                  minLength={1}
                  name="password"
                  placeholder="Enter your password"
                  required
                  type={
                    showPassword
                      ? "text"
                      : "password"
                  }
                />

                <button
                  aria-label={
                    showPassword
                      ? "Hide password"
                      : "Show password"
                  }
                  className="login-password-toggle"
                  onClick={() => {
                    setShowPassword(
                      (current) => !current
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


            <div className="login-options">
              <label className="login-remember">
                <input
                  name="remember"
                  type="checkbox"
                />

                <span>
                  Keep me signed in
                </span>
              </label>

              <span className="login-secure-connection">
                <span aria-hidden="true">
                  ●
                </span>

                Secure connection
              </span>
            </div>


            <button
              className="login-submit"
              type="submit"
            >
              <>
                Sign in

                <span aria-hidden="true">
                  →
                </span>
              </>
            </button>
          </form>


          <div className="login-divider">
            <span>
              or
            </span>
          </div>


          <button
            className="login-passkey"
            onClick={
              handlePasskeyLogin
            }
            type="button"
          >
            <span
              aria-hidden="true"
              className="login-passkey-icon"
            >
              ◆
            </span>

            <span>
              Sign in with a passkey
            </span>

            <span
              aria-hidden="true"
              className="login-passkey-arrow"
            >
              →
            </span>
          </button>


          <p className="login-passkey-description">
            Use a passkey saved on this device, a phone,
            Windows Hello, Touch ID, or a compatible
            security key.
          </p>


          <div className="login-create-account">
            <span>
              Don&apos;t have an account?
            </span>

            <Link to="/signup">
              Create account
            </Link>
          </div>


          <div className="login-help">
            <Link to="/#platform">
              Need help signing in?
            </Link>
          </div>


          <p className="login-legal">
            By continuing, you agree to the{" "}
            <Link to="/#security">
              Terms
            </Link>{" "}
            and acknowledge the{" "}
            <Link to="/#security">
              Privacy Policy
            </Link>
            .
          </p>
        </div>
      </section>
    </main>
  );
}


type SecurityFeatureProps = {
  children: React.ReactNode;
};


function SecurityFeature({
  children,
}: SecurityFeatureProps) {
  return (
    <div className="login-brand-feature">
      <span aria-hidden="true">
        ✓
      </span>

      <span>
        {children}
      </span>
    </div>
  );
}


type SecurityNodeProps = {
  icon: string;
  label: string;
  active?: boolean;
};


function SecurityNode({
  icon,
  label,
  active = false,
}: SecurityNodeProps) {
  return (
    <div
      className={
        [
          "login-security-node",
          active
            ? "is-active"
            : "",
        ]
          .filter(Boolean)
          .join(" ")
      }
    >
      <span aria-hidden="true">
        {icon}
      </span>

      <strong>
        {label}
      </strong>
    </div>
  );
}


function SecurityConnector() {
  return (
    <div
      aria-hidden="true"
      className="login-security-connector"
    >
      <span />
      <strong>
        →
      </strong>
    </div>
  );
}
