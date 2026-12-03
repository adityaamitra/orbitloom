export const TABS = ["Home", "Assistant", "Devices", "Flows"] as const;

export default function Home() {
  return (
    <>
      <main>
        <h1>Orbitloom</h1>
        <p className="card">Scaffold only. No devices are connected and nothing can be executed.</p>
      </main>
      <nav aria-label="Primary">
        {TABS.map((tab) => (
          <span key={tab} aria-current={tab === "Home" ? "page" : undefined}>
            {tab}
          </span>
        ))}
      </nav>
    </>
  );
}
