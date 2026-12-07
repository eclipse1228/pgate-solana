'use client';

import React, { createContext, useContext, useState } from 'react';

export type Lang = 'ko' | 'en';

interface LangContextValue {
  lang: Lang;
  setLang: (l: Lang) => void;
  t: (ko: string, en: string) => string;
}

const LangContext = createContext<LangContextValue>({
  lang: 'ko',
  setLang: () => {},
  t: (ko) => ko,
});

export function LangProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLang] = useState<Lang>('ko');
  const t = (ko: string, en: string) => (lang === 'ko' ? ko : en);
  return (
    <LangContext.Provider value={{ lang, setLang, t }}>
      {children}
    </LangContext.Provider>
  );
}

export function useLang() {
  return useContext(LangContext);
}
