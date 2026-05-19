import type { Metadata } from "next";
import "@xyflow/react/dist/style.css";
import "@/styles/globals.css";

export const metadata: Metadata = {
  title: "SecuScan AI",
  description: "Cybersecurity SaaS platform scaffold",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body>{children}</body>
    </html>
  );
}
