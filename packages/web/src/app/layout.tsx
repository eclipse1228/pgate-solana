import type { Metadata } from 'next';
import { IBM_Plex_Mono, Inter, Noto_Sans_KR, Space_Grotesk } from 'next/font/google';
import './globals.css';

const spaceGrotesk = Space_Grotesk({
  subsets: ['latin'],
  weight: ['500', '600', '700'],
  variable: '--font-display',
  display: 'swap',
});

const inter = Inter({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-inter',
  display: 'swap',
});

const notoSansKr = Noto_Sans_KR({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-kr',
  display: 'swap',
});

const ibmPlexMono = IBM_Plex_Mono({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-mono',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'ProofGate v2 — Non-Custodial Solana Pre-Execution Firewall & C2SP Audit Black-Box',
  description:
    'Arkham-grade Solana pre-execution policy firewall & zero-trust C2SP/RFC 9162 audit black-box. Squads v4 decoding, LiteSVM v1.6.3 Velocity & Circuit Breaker, Token-2022 audit, and Chrome MV3 local Hard-Deny.',
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html
      lang="ko"
      className={`dark ${spaceGrotesk.variable} ${inter.variable} ${notoSansKr.variable} ${ibmPlexMono.variable}`}
    >
      <body className="min-h-screen bg-[#06070A] font-sans text-[#EDF2F7] antialiased selection:bg-[#2563EB]/30 selection:text-white">
        {children}
      </body>
    </html>
  );
}
