"use client";

import Link from "next/link";

import type {
  FormEvent,
} from "react";

import {
  useMemo,
  useState,
} from "react";

import "./organization.css";


type OrganizationPath =
  | "create"
  | "join";


function createSlug(
  value: string
): string {
  return value
    .trim()
    .toLowerCase()
    .normalize("NFKD")
    .replace(
      /[\u0300-\u036f]/g,
      ""
    )
    .replace(
      /[^a-z0-9]+/g,
      "-"
    )
    .replace(
      /^-+|-+$/g,
      ""
    )
    .slice(
      0,
      100
    );
}


export default function OrganizationPage() {
  const [
    mode,
    setMode,
  ] = useState<OrganizationPath>(
    "create"
  );

  const [
    organizationName,
    setOrganizationName,
  ] = useState("");

  const [
    slugOverride,
    setSlugOverride,
  ] = useState("");

  const [
    slugWasEdited,
    setSlugWasEdited,
  ] = useState(false);

  const [
    invitationCode,
    setInvitationCode,
  ] = useState("");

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


  const generatedSlug = useMemo(
    () => createSlug(
      organizationName
    ),
    [
      organizationName,
    ]
  );


  const organizationSlug = (
    slugWasEdited
      ? createSlug(
          slugOverride
        )
      : generatedSlug
  );


  function switchMode(
    nextMode: OrganizationPath
  ) {
    setMode(
      nextMode
    );

    setMessage(
      null
    );
  }


  async function handleCreate(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    setMessage(
      null
    );


    if (
      !organizationName.trim()
    ) {
      setMessage(
        "Enter an organization name."
      );

      return;
    }


    if (
      organizationSlug.length < 2
    ) {
      setMessage(
        "Enter a valid organization identifier."
      );

      return;
    }


    setSubmitting(
      true
    );


    /*
     * Future OSHA Identity API:
     *
     * POST /identity/organizations
     *
     * {
     *   name:
     *     organizationName,
     *
     *   slug:
     *     organizationSlug
     * }
     *
     * Server flow:
     *
     * verified user
     *      ↓
     * validate organization policy
     *      ↓
     * normalize + reserve slug
     *      ↓
     * create organization
     *      ↓
     * create active membership
     *      ↓
     * assign initial owner role
     *      ↓
     * audit organization.created
     *      ↓
     * /signup/security
     *
     * The server must NOT trust the browser to
     * assign itself arbitrary roles or permissions.
     */


    try {
      await new Prom*se(
        (resolve) => {
       *  window.setTimeout(
            r*solve,
            350
          )*
        }
      );


      setMessage(
        "Organization creation is not connected yet."
      );

    } finally {
      setSubmitting(
        false
      );
    }
  }


  async function handleJoin(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    setMessage(
      null
    );


    if (
      invitationCode.trim().length
      < 6
    ) {
      setMessage(
        "Enter a valid invitation code."
      );

      return;
    }


    setSubmitting(
      true
    );


    /*
     * Future flow:
     *
     * POST /identity/invitations/accept
     *
     * {
     *   token:
     *     invitationCode
     * }
     *
     * Production invitations should normally use
     * a high-entropy opaque token delivered through
     * an invitation link.
     *
     * PostgreSQL should store only its verifier/hash.
     *
     * Server validates:
     *
     * - invitation exists
     * - invitation is not expired
     * - invitation is not already consumed
     * - invited email/user matches policy
     * - organization is active
     * - requested role is authorized
     *
     * Then:
     *
     * invitation consumed
     *       ↓
     * membership activated
     *       ↓
     * authorized roles assigned
     *       ↓
     * audit event
     *       ↓
     * /signup/security
     */


    try {
      await new Prom*se(
        (resolve) => {
       *  window.setTimeout(
            r*solve,
            350
          )*
        }
      );


      setMes*age(
        "Organization invitat*ons are not connected yet."
      *;

    } finally {
      setSubmit*ing(
        false
      );
    }
* }


  return (
    <main classNam*="organization-page">
      <secti*n className="organization-brand-pa*el">
        <Link
          aria-*abel="Return to OSHA homepage"
   *      className="organization-bran*"
          href="/"
        >
   *      <span
            aria-hidde*="true"
            className="org*nization-brand-mark"
          >
 *          O
          </span>

   *      <span className="organizatio*-brand-copy">
            <strong>*              OSHA
            </s*rong>

            <small>
       *      Security Platform
          * </small>
          </span>
      * </Link>


        <div className=*organization-brand-content">
     *    <div className="organization-e*ebrow">
            <span aria-hid*en="true" />

            OSHA Ide*tity
          </div>


          *h1>
            Establish your
   *        <span>
              {" "}*              security workspace.
*           </span>
          </h1>*

          <p>
            Organi*ations define the security boundar* for
            members, roles, p*rmissions, assets, findings,
     *      integrations, and Settings a*ross OSHA.
          </p>


      *   <div className="organization-pr*gress">
            <ProgressStep
*             complete
            * number="01"
              title="*ccount"
              description=*Account created"
            />

 *          <ProgressConnector
     *        complete
            />

 *          <ProgressStep
          *   complete
              number="*2"
              title="Verify"
  *           description="Identity v*rified"
            />

          * <ProgressConnector
              *omplete
            />

          * <ProgressStep
              activ*
              number="03"
       *      title="Organization"
       *      description="Establish tenan* context"
            />

        *   <ProgressConnector />

        *   <ProgressStep
              num*er="04"
              title="Secur*"
              description="Passk*y and MFA"
            />
        * </div>


          <div className*"organization-boundary">
         *  <div className="organization-bou*dary-header">
              <span>*                Organization bound*ry
              </span>

        *     <strong>
                Tena*t isolation
              </strong*
            </div>

            <*iv className="organization-boundar*-flow">
              <BoundaryNod*
                label="User"
    *           value="Identity"
      *       />

              <Boundary*onnector />

              <Bounda*yNode
                active
     *          label="Membership"
     *          value="Organization"
              />

              <BoundaryConnector />

              <BoundaryNode
                label="Access"
                value="Roles"
              />
            </div>
          </div>
        </div>


        <div className="organization-brand-footer">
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
        aria-labelledby="organization-title"
        className="organization-form-panel"
      >
        <div className="organization-card">
          <Link
            aria-label="Return to OSHA homepage"
            className="organization-mobile-brand"
            href="/"
          >
            <span aria-hidden="true">
              O
            </span>

            <strong>
              OSHA
            </strong>
          </Link>


          <header className="organization-heading">
            <span>
              Step 3 of 4
            </span>

            <h2 id="organization-title">
              Your organization
            </h2>

            <p>
              Create a new security workspace or join an
              organization that has invited you.
            </p>
          </header>


          <div
            aria-label="Organization onboarding method"
            className="organization-mode-selector"
            role="group"
          >
            <button
              aria-pressed={
                mode === "create"
              }
              className={
                mode === "create"
                  ? "is-active"
                  : ""
              }
              onClick={() => {
                switchMode(
                  "create"
                );
              }}
              type="button"
            >
              <span
                aria-hidden="true"
                className="organization-mode-icon"
              >
                +
              </span>

              <span>
                <strong>
                  Create organization
                </strong>

                <small>
                  Start a new OSHA workspace
                </small>
              </span>
            </button>


            <button
              aria-pressed={
                mode === "join"
              }
              className={
                mode === "join"
                  ? "is-active"
                  : ""
              }
              onClick={() => {
                switchMode(
                  "join"
                );
              }}
              type="button"
            >
              <span
                aria-hidden="true"
                className="organization-mode-icon"
              >
                →
              </span>

              <span>
                <strong>
                  Join organization
                </strong>

                <small>
                  Use an organization invitation
                </small>
              </span>
            </button>
          </div>


          {message ? (
            <div
              aria-live="polite"
              className="organization-message"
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


          {mode === "create" ? (
            <form
              className="organization-form"
              onSubmit={
                handleCreate
              }
            >
              <label
                className="organization-field"
                htmlFor="organization-name"
              >
                <span>
                  Organization name
                </span>

                <input
                  autoComplete="organization"
                  id="organization-name"
                  maxLength={200}
                  name="organization_name"
                  onChange={(event) => {
                    setOrganizationName(
                      event.target.value
                    );
                  }}
                  placeholder="Acme Corporation"
                  required
                  type="text"
                  value={
                    organizationName
                  }
                />

                <small>
                  This is the organization name members
                  will see throughout OSHA.
                </small>
              </label>


              <label
                className="organization-field"
                htmlFor="organization-slug"
              >
                <span>
                  Workspace identifier
                </span>

                <div className="organization-slug-control">
                  <span>
                    osha.app/
                  </span>

                  <input
                    autoCapitalize="none"
                    autoComplete="off"
                    autoCorrect="off"
                    id="organization-slug"
                    maxLength={100}
                    minLength={2}
                    name="organization_slug"
                    onChange={(event) => {
                      setSlugWasEdited(
                        true
                      );

                      setSlugOverride(
                        event.target.value
                      );
                    }}
                    placeholder="acme"
                    required
                    spellCheck={false}
                    type="text"
                    value={
                      organizationSlug
                    }
                  />
                </div>

                <small>
                  Used as a readable organization
                  identifier. The server will validate
                  availability before creation.
                </small>
              </label>


              <div className="organization-owner-card">
                <div
                  aria-hidden="true"
                  className="organization-owner-icon"
                >
                  O
                </div>

                <div>
                  <span>
                    Initial membership
                  </span>

                  <strong>
                    Organization owner
                  </strong>

                  <p>
                    The creating account becomes the
                    initial owner through a
                    server-controlled role assignment.
                  </p>
                </div>
              </div>


              <button
                className="organization-submit"
                disabled={
                  submitting
                }
                type="submit"
              >
                {submitting ? (
                  <>
                    <span
                      aria-hidden="true"
                      className="organization-spinner"
                    />

                    Creating organization...
                  </>
                ) : (
                  <>
                    Create organization

                    <span aria-hidden="true">
                      →
                    </span>
                  </>
                )}
              </button>
            </form>
          ) : (
            <form
              className="organization-form"
              onSubmit={
                handleJoin
              }
            >
              <div className="organization-invite-intro">
                <div
                  aria-hidden="true"
                  className="organization-invite-icon"
                >
                  ✉
                </div>

                <div>
                  <strong>
                    Join with an invitation
                  </strong>

                  <p>
                    Organization administrators can invite
                    members to an existing OSHA workspace.
                  </p>
                </div>
              </div>


              <label
                className="organization-field"
                htmlFor="organization-invitation"
              >
                <span>
                  Invitation code
                </span>

                <input
                  autoCapitalize="none"
                  autoComplete="off"
                  autoCorrect="off"
                  id="organization-invitation"
                  name="invitation"
                  onChange={(event) => {
                    setInvitationCode(
                      event.target.value
                    );
                  }}
                  placeholder="Enter invitation code"
                  required
                  spellCheck={false}
                  type="text"
                  value={
                    invitationCode
                  }
                />

                <small>
                  In production, you can usually open the
                  invitation link from your email instead.
                </small>
              </label>


              <button
                className="organization-submit"
                disabled={
                  submitting
                }
                type="submit"
              >
                {submitting ? (
                  <>
                    <span
                      aria-hidden="true"
                      className="organization-spinner"
                    />

                    Checking invitation...
                  </>
                ) : (
                  <>
                    Join organization

                    <span aria-hidden="true">
                      →
                    </span>
                  </>
                )}
              </button>
            </form>
          )}


          <div className="organization-development">
            <span aria-hidden="true">
              ◇
            </span>

            <div>
              <strong>
                Development preview
              </strong>

              <p>
                Organization persistence is not connected
                yet. Continue to account security to
                preview the remaining onboarding flow.
              </p>
            </div>

            <Link
              href="/signup/security"
            >
              Continue
              <span aria-hidden="true">
                →
              </span>
            </Link>
          </div>


          <div className="organization-security-note">
            <span aria-hidden="true">
              i
            </span>

            <p>
              Organization ownership, membership roles,
              permissions, and tenant identifiers will be
              assigned and validated by OSHA Identity on
              the server, not by browser-submitted access
              fields.
            </p>
          </div>


          <p className="organization-account-link">
            Using a different account?{" "}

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
          "organization-progress-step",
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
      <span className="organization-progress-number">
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
          "organization-progress-connector",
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
          "organization-boundary-node",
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
      className="organization-boundary-connector"
    >
      <span />
      <strong>
        →
      </strong>
    </div>
  );
}
