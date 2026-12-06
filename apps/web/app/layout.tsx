import type { Metadata, Viewport } from "next";
import { Nav } from "../components/Nav";
import "./globals.css";

export const metadata: Metadata = {
  title: "Orbitloom",
  description: "Your devices. Your context. Your control.",
  manifest: "/manifest.webmanifest",
  appleWebApp: { capable: true, title: "Orbitloom", statusBarStyle: "black-translucent" },
  icons: { apple: "/apple-touch-icon.png", icon: "/icon-192.png" },
  referrer: "no-referrer",
};

export const viewport: Viewport = {
  themeColor: "#13213a",
  colorScheme: "dark",
  width: "device-width",
  initialScale: 1,
  viewportFit: "cover",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <main>{children}</main>
        <Nav />
      </body>
    </html>
  );
}
