import "./globals.css";
import type { ReactNode } from "react";

export const metadata = {
  title: "Tether",
  description: "Task-bound contracts for AI coding agents",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
