

OSHA Identity Auth
Overview

OSHA Identity Auth is the identity, authentication, authorization, and access-management platform for the OSHA application ecosystem.

The goal is to build our own internal identity platform rather than making OSHA dependent on services such as Okta or Auth0 for its core authentication.

OSHA Identity Auth will become the central security service responsible for:

User accounts
Organizations and tenants
Authentication
Passwords
Passkeys
Multi-factor authentication
Sessions
Roles
Permissions
OAuth 2.0
OpenID Connect
JWT access tokens
Refresh tokens
Application/client authentication
Account recovery
Security events
Identity audit history
Future enterprise identity federation

The platform should ultimately allow OSHA applications to authenticate through a common flow:

User
  ↓
OSHA Identity Auth
  ↓
Authentication
  ↓
Session
  ↓
Organization / Tenant
  ↓
Roles + Permissions
  ↓
OAuth / OpenID Connect
  ↓
OSHA Access Token
  ↓
OSHA APIs

Project Goals

OSHA Identity Auth should provide a complete identity foundation for all OSHA applications.

The system is intended to answer five fundamental questions:

Who is this user?
        ↓
How did they authenticate?
        ↓
Which organization are they operating in?
        ↓
What are they allowed to do?
        ↓
Which applications/resources may they access?


The platform should provide these answers consistently to every OSHA service.

1. Native OSHA User Accounts

OSHA will maintain its own user identities.

A user will have an internal permanent identifier such as:

User ID
Username
Display name
Email addresses
Account status
Locale
Time zone
Created date
Last login
Security state


A UUID will act as the permanent identity.

For example:

User

ID:
550e8400-e29b-41d4-a716-446655440000

Username:
alice

Display Name:
Alice Smith

Primary Email:
alice@example.com

Status:
active


Email addresses and usernames are attributes of the user. They are not the permanent identity itself.

2. Organizations and Multi-Tenancy

OSHA Identity Auth will support multiple organizations.

Users will join organizations through memberships.

User
  ↓
Organization Membership
  ↓
Organization


This allows one user to belong to multiple organizations.

Example:

Alice Smith

├── Acme Corporation
│   └── Administrator
│
├── Contoso
│   └── Security Analyst
│
└── Fabrikam
    └── Viewer


Permissions will therefore be evaluated within the active organization.

3. Tenant Isolation

Every authenticated OSHA request must operate inside an explicit tenant or organization boundary.

A successful identity resolution should eventually produce something similar to:

User ID
Organization ID
Membership ID
Session ID
Permissions
Authentication methods


Application code should never trust a tenant identifier supplied arbitrarily by the browser.

The authenticated identity determines the tenant context.

4. Roles and Permissions

OSHA Identity Auth will provide Role-Based Access Control.

The hierarchy will be:

User
  ↓
Organization Membership
  ↓
Role
  ↓
Permissions


Example roles could include:

Owner
Administrator
Security Administrator
Security Analyst
Integration Administrator
Auditor
Viewer


Applications should authorize using explicit permissions.

For example:

settings.general:read
settings.general:write

settings.integrations:read
settings.integrations:write
settings.integrations:sync

settings.notifications:read
settings.notifications:write

settings.data:read
settings.data:write

settings.api:read
settings.api:write

settings.webhook:create
settings.webhook:rotate
settings.webhook:delete

settings.advanced:read
settings.advanced:write
settings.advanced:fail-open


This makes permissions reusable across the OSHA platform.

5. OSHA Principal

All authentication mechanisms should eventually produce the same internal identity object.

Conceptually:

Principal

subject_id
tenant_id
organization_id
membership_id
session_id
authentication_methods
permissions


OSHA services can then use:

principal.subject_id
principal.tenant_id
principal.organization_id
principal.permissions


and:

principal.has_permission(...)
principal.require_permission(...)


This creates one authorization model regardless of how the user authenticated.

6. Password Authentication

OSHA Identity Auth will support native password authentication.

Passwords must never be stored in plaintext.

The intended flow is:

Password
   ↓
Argon2id password hashing
   ↓
Password hash
   ↓
Database


The identity system will support:

Password creation
Password verification
Password changing
Password resets
Password-compromise response
Login failure tracking
Account lockout


Password handling should use established security libraries rather than custom cryptography.

7. Passkeys

The platform should support passwordless authentication through WebAuthn/FIDO2 passkeys.

This will allow authentication using technologies such as:

Windows Hello
Apple Touch ID
Apple Face ID
Android passkeys
Hardware security keys
Built-in platform authenticators


Conceptually:

OSHA Login
    ↓
WebAuthn challenge
    ↓
User authenticates with device
    ↓
Cryptographic assertion
    ↓
OSHA verifies public key
    ↓
Authenticated session


Passkeys should eventually become a preferred authentication method.

8. Multi-Factor Authentication

OSHA Identity Auth should support multiple MFA mechanisms.

Initial targets:

Passkeys / WebAuthn
TOTP authentication applications
Recovery codes


Example TOTP applications include:

Microsoft Authenticator
Google Authenticator
1Password
Bitwarden
Aegis


MFA policies may eventually be configurable by organization.

9. Account Recovery

The identity platform will provide secure account recovery.

Potential recovery mechanisms include:

Email verification
Password reset links
Recovery codes
Administrative recovery
Passkey recovery
MFA recovery


Recovery tokens and recovery codes must be:

Random
Short-lived where applicable
Single-use
Stored as hashes
Audited

10. Sessions

OSHA Identity Auth will maintain server-known authentication sessions.

A session should track information such as:

User
Organization
Membership
Authentication methods
Authentication time
Creation time
Last activity
Idle expiration
Absolute expiration
Revocation state


This allows users and administrators to revoke sessions.

Eventually the UI should support something similar to:

Your Sessions

Chrome / Windows
New York
Current session

Safari / iPhone
Last active 3 hours ago
[Revoke]

Chrome / MacBook
Last active yesterday
[Revoke]

11. JWT Access Tokens

OSHA Identity Auth will issue short-lived internal JWT access tokens for OSHA APIs.

Conceptually:

Authenticated Session
        ↓
OSHA Identity
        ↓
Signed Access JWT
        ↓
OSHA API
        ↓
Principal


A token may identify:

Issuer
Subject
Audience
Session
Tenant
Organization
Membership
Authentication time
Authentication methods
Issued time
Expiration
Token ID


Access tokens should remain short-lived.

12. Asymmetric Token Signing

OSHA Identity should use asymmetric signing for access tokens and OpenID Connect ID tokens.

Conceptually:

OSHA Identity
     ↓
Private signing key
     ↓
JWT

OSHA APIs
     ↓
Public verification key
     ↓
Verify JWT


Private signing keys should eventually live in protected key-management infrastructure rather than ordinary application configuration.

Potential infrastructure includes:

Azure Key Vault
AWS KMS
Google Cloud KMS
HashiCorp Vault
Hardware Security Modules

13. Signing-Key Rotation

The platform must support multiple token-signing keys simultaneously.

For example:

Key A
status = retiring

Key B
status = active


New tokens are signed using Key B.

Existing valid tokens signed using Key A can still be verified during the allowed transition period.

This allows cryptographic keys to be rotated without immediately invalidating every active user.

14. JWKS

OSHA Identity Auth will publish public token-verification keys through a JWKS endpoint.

Expected endpoint:

/.well-known/jwks.json


Authorized applications can use those public keys to validate OSHA tokens without obtaining private signing material.

15. Refresh Tokens

The platform will support rotating refresh tokens for appropriate OAuth clients and sessions.

Refresh tokens should be random opaque values.

Conceptually:

Refresh Token A
      ↓
Used successfully
      ↓
A becomes unusable
      ↓
Refresh Token B issued


If Token A appears again:

Refresh Token A reused
         ↓
Possible credential theft
         ↓
Revoke token family
         ↓
Revoke affected session
         ↓
Require authentication
         ↓
Security event


This provides refresh-token replay detection.

16. OAuth 2.0 Authorization Server

OSHA Identity Auth will operate as an OAuth authorization server for OSHA applications.

The initial supported browser/mobile flow should be:

Authorization Code
+
PKCE S256


Example:

OSHA Console
      ↓
OSHA Identity /authorize
      ↓
Authenticate
      ↓
Authorize application
      ↓
Authorization code
      ↓
OSHA Console
      ↓
OSHA Identity /token
      ↓
PKCE validation
      ↓
Access token
ID token
Refresh token when allowed


OSHA should not depend on the OAuth implicit flow.

17. OAuth Clients

Applications connecting to OSHA Identity will be represented as OAuth clients.

Examples:

OSHA Web Console
OSHA Mobile App
OSHA CLI
OSHA Administration Portal
Internal automation applications
Partner applications


Clients may be:

Public
Confidential


Browser-based JavaScript clients cannot safely protect a permanent client secret and should use PKCE.

18. Redirect URIs

OAuth clients will explicitly register allowed redirect URIs.

Example:

https://console.example.com/auth/callback


OSHA Identity should not permit arbitrary redirect targets supplied at runtime.

This protects OAuth login flows from redirect-based token and authorization-code theft.

19. OpenID Connect

On top of OAuth, OSHA Identity Auth will implement OpenID Connect.

This turns the platform into an standards-based Identity Provider.

Initial OIDC capabilities should include:

Discovery
Authorization
Token endpoint
ID tokens
UserInfo
JWKS
Logout
Revocation


Initial scopes:

openid
profile
email
offline_access

20. OIDC Discovery

Applications should be able to discover OSHA Identity configuration through:

/.well-known/openid-configuration


The document will describe endpoints and supported capabilities.

Conceptually:

issuer
authorization_endpoint
token_endpoint
userinfo_endpoint
jwks_uri
revocation_endpoint
scopes_supported
grant_types_supported
response_types_supported
code_challenge_methods_supported
signing algorithms


This makes OSHA Identity compatible with standards-aware clients.

21. ID Tokens

OIDC authentication will issue ID tokens.

An ID token represents the authentication event.

Conceptually:

issuer
subject
audience
issued time
expiration
authentication time
nonce
session ID
authentication methods


ID tokens and API access tokens serve different purposes.

ID token
    ↓
Who authenticated?

Access token
    ↓
What API may this caller access?

22. UserInfo

OSHA Identity should provide the standard OpenID Connect UserInfo endpoint.

Conceptually:

/oauth2/userinfo


Depending on consent and requested scopes, it could return approved identity attributes such as:

sub
name
preferred_username
email
email_verified
locale


Only explicitly authorized claims should be returned.

23. Consent

OAuth/OIDC applications may require user or organization authorization before receiving certain scopes.

Example:

OSHA Analytics wants:

✓ Basic profile
✓ Email address
✓ Read findings
✗ Update findings

[Cancel] [Allow]


Consent should be recorded so the user does not necessarily need to approve the same unchanged request repeatedly.

Administrative policies may pre-authorize trusted first-party OSHA applications.

24. Logout

Logout must revoke or invalidate the appropriate server session.

Logout
  ↓
Session revoked
  ↓
Refresh tokens revoked
  ↓
Browser credentials cleared


OIDC logout support can later allow applications participating in a session to respond appropriately.

25. Security Audit

Authentication and authorization events should create structured security records.

Examples:

User registered
Email verified
Login succeeded
Login failed
Account locked
Password changed
Password reset
Passkey added
Passkey removed
MFA enabled
MFA failed
Session created
Session revoked
Refresh token rotated
Refresh-token replay detected
OAuth consent granted
OAuth consent removed
Authorization denied
Role assigned
Role removed
Permission changed
Signing key rotated


Audit records should reference identifiers, not secrets.

26. Security Event Monitoring

Identity events should eventually feed security monitoring.

Examples of potentially suspicious behavior:

Repeated failed authentication
Refresh-token reuse
Large geographic change
Many MFA failures
Repeated account recovery
Unexpected privileged role grant
OAuth consent to high-risk scopes
Repeated authorization-code failures
Disabled-user authentication attempts


The platform can later integrate these events into OSHA's security/incident functionality.

27. Native First, Federation Later

OSHA Identity will initially be capable of operating independently.

OSHA User
    ↓
OSHA Identity
    ↓
OSHA Applications




However, future enterprise federation should remain possible:

Microsoft Entra ID ─┐
Okta                ├──→ OSHA Identity
Google Workspace    │        ↓
Other OIDC IdP ─────┘     OSHA User
                            ↓
                        Membership
                            ↓
                      OSHA authorization


Federation should change how a user proves identity, not replace OSHA's membership and authorization model.

28. Machine Identities

Human users and machine clients remain different identity types.

                  OSHA Authorization
                   /              \
              Humans             Machines
                ↑                   ↑
          OSHA Identity          API Clients
                ↑                   ↑
     Password / Passkey       API credentials /
         / MFA / OIDC        workload identity


Both should eventually resolve to a common authorization abstraction where appropriate.

29. Security Principles

The project follows these principles.

Never trust browser authorization

The frontend may hide controls, but the backend always authorizes the action.

Never store plaintext passwords

Only strong password hashes.

Never store raw refresh tokens

Store one-way token hashes.

Never store recovery codes in plaintext

Store one-way hashes.

Never expose private signing keys

Use protected key infrastructure.

Keep access tokens short-lived

Long-lived authorization should remain tied to server-known sessions.

Rotate refresh tokens

A successful refresh replaces the previous refresh token.

Detect token replay

Reusing an old refresh token should trigger session/family revocation.

Enforce tenant boundaries

Tenant context comes from authenticated membership, not arbitrary request data.

Fail closed

If authorization cannot be evaluated safely, deny the request.

Audit critical changes

Privileges, credentials, sessions, MFA, recovery, OAuth authorization, and key changes need security events.

30. What We Are Not Building

OSHA Identity Auth is not intended to invent new cryptographic algorithms.

We will use established standards and maintained security libraries for:

Argon2id
WebAuthn / FIDO2
TOTP
OAuth
OpenID Connect
JWT/JWS
PKCE
cryptographically secure randomness
constant-time comparisons


We own:

OSHA users
OSHA sessions
OSHA authorization
OSHA organizations
OSHA roles
OSHA permission model
OAuth client policy
OIDC server behavior
security policy
security audit


We do not invent new cryptography.

31. Planned Source Architecture
src/identity/
├── __init__.py
├── config.py
├── exceptions.py
├── security.py
├── dependencies.py
├── router.py
│
├── users/
├── organizations/
├── authorization/
├── credentials/
├── passkeys/
├── mfa/
├── recovery/
├── sessions/
├── tokens/
├── oauth/
├── oidc/
├── audit/
└── federation/


Persistence lives separately:

src/database/
├── user/
├── authorization/
├── credentials/
├── sessions/
├── oauth/
├── oidc/
└── security/

32. Development Roadmap
Phase 1: Database foundation

Build:

Users
Emails
Organizations
Memberships
Roles
Permissions
Credentials
Sessions
Refresh tokens
OAuth clients
Authorization codes
Signing-key metadata
Security events

Phase 2: Native authentication

Build:

Registration
Email verification
Password login
Password changes
Password reset
Account lockout
Logout
Sessions

Phase 3: Authorization

Build:

Principal
Tenant resolution
Membership resolution
Role assignment
Permission evaluation
FastAPI dependencies

Phase 4: Strong authentication

Build:

Passkeys
WebAuthn
TOTP
Recovery codes
MFA policy

Phase 5: Tokens

Build:

JWT claims
Signing-key management
Access-token generation
Access-token verification
JWKS
Key rotation

Phase 6: OAuth

Build:

OAuth clients
Redirect URIs
Authorization endpoint
Authorization codes
PKCE
Token endpoint
Refresh tokens
Consent
Revocation

Phase 7: OpenID Connect

Build:

OIDC discovery
ID tokens
Nonce handling
UserInfo
OIDC scopes
Logout

Phase 8: Security hardening

Build and test:

Rate limiting
Refresh-token replay detection
Session-management UI
Authentication auditing
Security alerts
CSRF protection
Strict CORS
Key rotation
Tenant-isolation testing
OAuth/OIDC security tests

Phase 9: Enterprise federation

Later:

External OIDC
Microsoft Entra ID
Okta
Google Workspace
SAML
SCIM
Enterprise user provisioning

End Goal

The final platform should allow this:

                OSHA Identity Auth
                       │
          ┌────────────┼────────────┐
          │            │            │
       Users        Security     Applications
          │            │            │
     ┌────┼────┐       │      ┌─────┼──────┐
     │    │    │       │      │     │      │
 Password │   MFA    Sessions Web   CLI   Mobile
          │            │
       Passkeys      Tokens
          │            │
          └─────┬──────┘
                │
              OAuth
                │
               OIDC
                │
        ┌───────┴────────┐
        │                │
    Access JWT        ID Token
        │
        ▼
    OSHA APIs
        │
        ▼
     Principal
        │
  ┌─────┼───────────┐
  ▼     ▼           ▼
 User  Tenant   Permissions


OSHA Identity Auth will be the trusted identity and authorization foundation for the entire OSHA platform.
