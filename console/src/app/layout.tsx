import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";

export const metadata: Metadata = {
  metadataBase: new URL(
    process.env.NEXT_PUBLIC_SITE_URL || "http://localhost:3000"
  ),

  title: {
    default: "OSHA | Security Operations Platform",
    template: "%s | OSHA",
  },

  description:
    "OSHA brings assets, findings, vulnerabilities, scans, incidents, integrations, and remediation workflows into one operational security platform.",

  applicationName: "OSHA",

  authors: [
    {
      name: "OSHA",
    },
  ],

  creator: "OSHA",
  publisher: "OSHA",

  keywords: [
    "OSHA",
    "security operations",
    "cybersecurity platform",
    "security findings",
    "asset inventory",
    "asset security",
    "vulnerability management",
    "attack surface management",
    "cloud security",
    "application security",
    "incident response",
    "security scanning",
    "security automation",
    "security integrations",
    "security posture management",
  ],

  category: "technology",

  classification: "Cybersecurity Software",

  referrer: "origin-when-cross-origin",

  formatDetection: {
    email: false,
    address: false,
    telephone: false,
  },

  robots: {
    index: true,
    follow: true,

    googleBot: {
      index: true,
      follow: true,
      "max-image-preview": "large",
      "max-snippet": -1,
      "max-video-preview": -1,
    },
  },

  openGraph: {
    type: "website",
    siteName: "OSHA",
    locale: "en_US",

    title: "OSHA | Security Operations Platform",

    description:
      "See your exposure, understand what matters, and fix risk faster with one operational security platform.",

    url: "/",

    images: [
      {
        url: "/og-image.png",
        width: 1200,
        height: 630,
        alt: "OSHA Security Operations Platform",
      },
    ],
  },

  twitter: {
    card: "summary_large_image",

    title: "OSHA | Security Operations Platform",

    description:
      "See your exposure, understand what matters, and fix risk faster.",

    images: [
      "/og-image.png",
    ],
  },

  icons: {
    icon: [
      {
        url: "/favicon.ico",
      },
      {
        url: "/icon.svg",
        type: "image/svg+xml",
      },
    ],

    apple: [
      {
        url: "/apple-touch-icon.png",
        sizes: "180x180",
      },
    ],
  },

  manifest: "/site.webmanifest",
};

export const viewport: Viewport = {
  width: "device-width",

  initialScale: 1,

  maximumScale: 5,

  colorScheme: "dark light",

  themeColor: [
    {
      media: "(prefers-color-scheme: dark)",
      color: "#070b14",
    },
    {
      media: "(prefers-color-scheme: light)",
      color: "#f5f7fb",
    },
  ],
};

type RootLayoutProps = Readonly<{
  children: ReactNode;
}>;

export default function RootLayout({
  children,
}: RootLayoutProps) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body>{children}</body>
    </html>
  );
}
