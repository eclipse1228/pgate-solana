import type { Metadata } from 'next';
import { Inter, JetBrains_Mono } from 'next/font/google';
import './globals.css';

const inter = Inter({
  subsets: ['latin'],
  variable: '--font-inter',
  display: 'swap',
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  variable: '--font-mono',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'ProofGate v2 — Solana Pre-Execution Firewall & Zero-Trust SOC',
  description:
    'Non-custodial, offline-deterministic Solana pre-sign security operations center with RFC 6962 Merkle transparency proofs, Squads v4 decoding, Busan STO Token-2022 audit, and AI Agent RPC Firewall.',
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="ko" className={`dark ${inter.variable} ${jetbrainsMono.variable}`}>
      <body className="min-h-screen bg-[#09090b] font-sans text-zinc-100 antialiased selection:bg-cyan-500/20 selection:text-cyan-100">
        {children}
      </body>
    </html>
  );
}
