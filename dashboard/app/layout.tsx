import "./globals.css";
import type { ReactNode } from "react";

export const metadata = { title: "Tether — task-bound contracts for AI coding agents", description: "Task-bound contracts for AI coding agents" };
export default function RootLayout({ children }: { children: ReactNode }) { return <html lang="en"><body>{children}</body></html>; }
