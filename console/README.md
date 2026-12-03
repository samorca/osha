# OSHA console

The console is a Vite + React Router application, not a file-based Next.js app.
[src/main.tsx](./src/main.tsx) starts the app; [src/app/router.tsx](./src/app/router.tsx)
registers public pages and the live console. Public navigation and the landing
sections live in [components/landing](./components/landing).

- `/docs/installation`: local setup and frontend development instructions.
- `/signup`: optional onboarding tour. No registration, email, or credential enrollment is performed.
- `/preview`: [sample workspace routes](./src/app/preview/routes.tsx), including
  the screens in [app/app](./app/app). Sample IDs are not API IDs.
- `/app`: operations overview. Live routes keep their own layout and preview
  access gate; sample pages must not replace them.

See the [repository setup guide](../README.md#operations-console) for the full
stack. From this directory use `npm ci`, then `npm run dev`. Use `npm run typecheck`
and `npm run build` to validate the console.