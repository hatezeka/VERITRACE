import { createContext, useContext } from 'react';

/** Opens "About this version" from anywhere in the live console (sidebar footer, section notes). */
export const AboutVersionContext = createContext<() => void>(() => undefined);
export const useOpenAboutVersion = () => useContext(AboutVersionContext);
