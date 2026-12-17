import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CVE Intel — Vulnerability Intelligence",
  description: "Local-first vulnerability intelligence and risk prioritization.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
