import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'ProofGate — Multi-Chain Pre-Sign Control & Zero-Trust Evidence Gate',
  description:
    'Deterministic, non-custodial pre-sign security gate and cryptographic Evidence Pack verifier for Solana, Token-2022, EVM, Sui/Move, and AI Agents.',
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen grid-bg text-slate-100 selection:bg-cyan-500/30">
        {children}
      </body>
    </html>
  );
}
