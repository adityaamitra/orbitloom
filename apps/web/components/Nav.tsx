"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const TABS = [
  { href: "/", label: "Home" },
  { href: "/assistant", label: "Assistant" },
  { href: "/devices", label: "Devices" },
  { href: "/flows", label: "Flows" },
] as const;

export function Nav() {
  const pathname = usePathname();
  return (
    <nav aria-label="Primary">
      {TABS.map((tab) => (
        <Link key={tab.href} href={tab.href} aria-current={pathname === tab.href ? "page" : undefined}>
          {tab.label}
        </Link>
      ))}
    </nav>
  );
}
