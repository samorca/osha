import { fileURLToPath, URL } from "node:url";

import react from "@vitejs/plugin-react";
import {
  defineConfig,
  loadEnv,
  type UserConfig,
} from "vite";


export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");

  const apiTarget =
    env.OSHA_API_PROXY_TARGET ||
    "http://127.0.0.1:8088";

  const config: UserConfig = {
    plugins: [
      react(),
    ],

    resolve: {
      alias: {
        "@": fileURLToPath(
          new URL("./src", import.meta.url),
        ),

        "@app": fileURLToPath(
          new URL("./src/app", import.meta.url),
        ),

        "@pages": fileURLToPath(
          new URL("./src/pages", import.meta.url),
        ),

        "@features": fileURLToPath(
          new URL("./src/features", import.meta.url),
        ),

        "@components": fileURLToPath(
          new URL("./src/components", import.meta.url),
        ),

        "@services": fileURLToPath(
          new URL("./src/services", import.meta.url),
        ),

        "@hooks": fileURLToPath(
          new URL("./src/hooks", import.meta.url),
        ),

        "@context": fileURLToPath(
          new URL("./src/context", import.meta.url),
        ),

        "@store": fileURLToPath(
          new URL("./src/store", import.meta.url),
        ),

        "@types": fileURLToPath(
          new URL("./src/types", import.meta.url),
        ),

        "@utils": fileURLToPath(
          new URL("./src/utils", import.meta.url),
        ),

        "@config": fileURLToPath(
          new URL("./src/config", import.meta.url),
        ),

        "@styles": fileURLToPath(
          new URL("./src/styles", import.meta.url),
        ),
      },
    },

    server: {
      host: "0.0.0.0",
      port: 5723,
      strictPort: true,

      proxy: {
        "/health": {
          target: apiTarget,
          changeOrigin: false,
        },

        "/api": {
          target: apiTarget,
          changeOrigin: false,
        },

        "/ws": {
          target: apiTarget,
          changeOrigin: false,
          ws: true,
        },
      },
    },

    preview: {
      host: "0.0.0.0",
      port: 5723,
      strictPort: true,
    },

    build: {
      target: "ES2022",
      cssTarget: "chrome95",
      outDir: "dist",
      assetsDir: "assets",
      sourcemap: false,
      emptyOutDir: true,
    },
  };

  return config;
});
