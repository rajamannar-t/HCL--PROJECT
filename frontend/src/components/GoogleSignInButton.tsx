import { useEffect, useRef, useState } from 'react';

interface GoogleCredentialResponse {
  credential?: string;
}

interface GoogleAccountsId {
  initialize: (config: {
    client_id: string;
    callback: (response: GoogleCredentialResponse) => void;
    auto_select?: boolean;
    cancel_on_tap_outside?: boolean;
  }) => void;
  renderButton: (
    parent: HTMLElement,
    options: {
      theme?: 'outline' | 'filled_blue' | 'filled_black';
      size?: 'large' | 'medium' | 'small';
      text?: 'signin_with' | 'signup_with' | 'continue_with' | 'signin';
      width?: number;
      shape?: 'rectangular' | 'pill' | 'circle' | 'square';
    }
  ) => void;
}

declare global {
  interface Window {
    google?: {
      accounts?: {
        id?: GoogleAccountsId;
      };
    };
  }
}

const GSI_SCRIPT_ID = 'google-identity-services-sdk';
const GSI_SCRIPT_SRC = 'https://accounts.google.com/gsi/client';

let scriptPromise: Promise<void> | null = null;

function loadGoogleIdentityScript(): Promise<void> {
  if (typeof window === 'undefined') return Promise.reject(new Error('Window unavailable'));
  if (window.google?.accounts?.id) return Promise.resolve();
  if (scriptPromise) return scriptPromise;

  scriptPromise = new Promise<void>((resolve, reject) => {
    const existing = document.getElementById(GSI_SCRIPT_ID) as HTMLScriptElement | null;
    if (existing) {
      existing.addEventListener('load', () => resolve(), { once: true });
      existing.addEventListener('error', () => reject(new Error('Failed to load Google Sign-In SDK.')), { once: true });
      return;
    }
    const script = document.createElement('script');
    script.id = GSI_SCRIPT_ID;
    script.src = GSI_SCRIPT_SRC;
    script.async = true;
    script.defer = true;
    script.onload = () => resolve();
    script.onerror = () => {
      scriptPromise = null;
      reject(new Error('Failed to load Google Sign-In SDK.'));
    };
    document.head.appendChild(script);
  });

  return scriptPromise;
}

interface GoogleSignInButtonProps {
  onCredential: (idToken: string) => void | Promise<void>;
  text?: 'signin_with' | 'signup_with' | 'continue_with' | 'signin';
  disabled?: boolean;
}

export function GoogleSignInButton({
  onCredential,
  text = 'continue_with',
  disabled = false,
}: GoogleSignInButtonProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const callbackRef = useRef(onCredential);
  callbackRef.current = onCredential;

  const clientId = (import.meta.env.VITE_GOOGLE_CLIENT_ID as string | undefined)?.trim() || '';
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    if (!clientId || disabled) return;
    let cancelled = false;

    loadGoogleIdentityScript()
      .then(() => {
        if (cancelled || !containerRef.current || !window.google?.accounts?.id) return;
        window.google.accounts.id.initialize({
          client_id: clientId,
          callback: (response) => {
            if (response.credential) {
              void callbackRef.current(response.credential);
            }
          },
          auto_select: false,
          cancel_on_tap_outside: true,
        });
        containerRef.current.innerHTML = '';
        const parentWidth = containerRef.current.parentElement?.clientWidth;
        const buttonWidth = parentWidth ? Math.min(400, Math.max(240, parentWidth)) : 320;
        window.google.accounts.id.renderButton(containerRef.current, {
          theme: 'outline',
          size: 'large',
          text,
          width: buttonWidth,
          shape: 'rectangular',
        });
        setLoadError(null);
      })
      .catch(() => {
        if (!cancelled) setLoadError('Unable to load Google Sign-In right now.');
      });

    return () => {
      cancelled = true;
    };
  }, [clientId, text, disabled]);

  if (!clientId) {
    return (
      <div className="w-full rounded border border-dashed border-[#DDD9CC] bg-[#F7F6F1] px-4 py-2.5 text-center text-xs text-[#4E5A52]">
        Google sign-in requires <code className="font-mono text-[11px]">VITE_GOOGLE_CLIENT_ID</code> to be configured.
      </div>
    );
  }

  return (
    <div className="w-full flex flex-col items-center gap-1.5">
      <div
        ref={containerRef}
        className={`w-full flex justify-center min-h-[40px] ${disabled ? 'opacity-60 pointer-events-none' : ''}`}
      />
      {loadError && <p className="text-xs text-[#9E2626]">{loadError}</p>}
    </div>
  );
}
