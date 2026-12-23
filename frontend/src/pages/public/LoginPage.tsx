import { useEffect, useState } from 'react';
import { useForm } from 'react-hook-form';
import { Link, useNavigate } from 'react-router-dom';
import { KeyRound, ShieldCheck } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';
import { extractApiError } from '../../lib/apiClient';
import { homeRouteForRole } from '../../lib/roleRoutes';
import { GoogleSignInButton } from '../../components/GoogleSignInButton';
import { ErrorBanner, inputClass, labelClass, primaryBtnClass, secondaryBtnClass } from '../../components/ui/Primitives';
import type { RoleName } from '../../types/api';

interface LoginForm {
  email: string;
  password: string;
}

type AuthMode = 'password' | 'otp';

export function LoginPage() {
  const { login, requestLoginOtp, verifyOtp, loginWithGoogle, sessionNotice, clearSessionNotice } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [mode, setMode] = useState<AuthMode>('password');
  const [serverError, setServerError] = useState<string | null>(null);
  const [infoNotice, setInfoNotice] = useState<string | null>(null);

  // Shared OTP verification state (used for both 2FA and passwordless Email OTP)
  const [otpEmail, setOtpEmail] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [otpStep, setOtpStep] = useState<'idle' | 'verify-login' | 'verify-2fa'>('idle');
  const [challengeToken, setChallengeToken] = useState<string | null>(null);
  const [maskedEmail, setMaskedEmail] = useState('');
  const [resendIn, setResendIn] = useState(0);
  const [otpBusy, setOtpBusy] = useState(false);

  // Google account role selection for first-time sign-ups
  const [googleRole, setGoogleRole] = useState<Exclude<RoleName, 'ADMIN'>>('FARMER');
  const [googleBusy, setGoogleBusy] = useState(false);

  useEffect(() => {
    if (resendIn <= 0) return;
    const timer = window.setInterval(() => {
      setResendIn((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [resendIn]);

  const {
    register,
    handleSubmit,
    setError,
    formState: { errors, isSubmitting },
  } = useForm<LoginForm>();

  const resetMessages = () => {
    setServerError(null);
    setInfoNotice(null);
    clearSessionNotice();
  };

  const onPasswordSubmit = async (values: LoginForm) => {
    resetMessages();
    try {
      const outcome = await login(values.email, values.password);
      if (outcome.requiresOtp) {
        setChallengeToken(outcome.challengeToken);
        setMaskedEmail(outcome.maskedEmail);
        setOtpEmail(values.email.trim());
        setOtpCode('');
        setResendIn(outcome.resendAfterSeconds);
        setOtpStep('verify-2fa');
        setInfoNotice(`Enter the 6-digit verification code sent to ${outcome.maskedEmail}.`);
        return;
      }
      showToast(`Signed in as ${outcome.user.fullName}.`, 'success');
      navigate(homeRouteForRole(outcome.user.role), { replace: true });
    } catch (err) {
      const parsed = extractApiError(err);
      setServerError(parsed.message);
      if (parsed.fieldErrors) {
        Object.entries(parsed.fieldErrors).forEach(([field, msg]) => {
          setError(field as keyof LoginForm, { message: msg });
        });
      }
    }
  };

  const onSendLoginOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    resetMessages();
    const email = otpEmail.trim();
    if (!email || !email.includes('@')) {
      setServerError('Enter a valid registered email address.');
      return;
    }
    setOtpBusy(true);
    try {
      const res = await requestLoginOtp(email);
      setMaskedEmail(res.maskedEmail);
      setResendIn(res.resendAfterSeconds);
      setOtpCode('');
      setOtpStep('verify-login');
      setInfoNotice(`If an account matches ${res.maskedEmail}, a 6-digit code has been sent.`);
    } catch (err) {
      setServerError(extractApiError(err).message);
    } finally {
      setOtpBusy(false);
    }
  };

  const onVerifyOtpSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    resetMessages();
    const clean = otpCode.replace(/\D/g, '');
    if (clean.length !== 6) {
      setServerError('Enter the 6-digit numeric verification code.');
      return;
    }
    setOtpBusy(true);
    try {
      const user = await verifyOtp(
        otpStep === 'verify-2fa' && challengeToken
          ? { challengeToken, code: clean }
          : { email: otpEmail.trim(), code: clean }
      );
      showToast(`Verified and signed in as ${user.fullName}.`, 'success');
      navigate(homeRouteForRole(user.role), { replace: true });
    } catch (err) {
      setServerError(extractApiError(err).message);
    } finally {
      setOtpBusy(false);
    }
  };

  const handleResendOtp = async () => {
    if (resendIn > 0 || !otpEmail.trim()) return;
    resetMessages();
    setOtpBusy(true);
    try {
      const res = await requestLoginOtp(otpEmail.trim());
      setMaskedEmail(res.maskedEmail);
      setResendIn(res.resendAfterSeconds);
      setInfoNotice(`A fresh 6-digit code was requested for ${res.maskedEmail}.`);
      if (otpStep === 'verify-2fa') {
        setChallengeToken(null);
        setOtpStep('verify-login');
      }
    } catch (err) {
      setServerError(extractApiError(err).message);
    } finally {
      setOtpBusy(false);
    }
  };

  const handleGoogleCredential = async (idToken: string) => {
    resetMessages();
    setGoogleBusy(true);
    try {
      const user = await loginWithGoogle(idToken, googleRole);
      showToast(`Signed in with Google as ${user.fullName}.`, 'success');
      navigate(homeRouteForRole(user.role), { replace: true });
    } catch (err) {
      setServerError(extractApiError(err).message);
    } finally {
      setGoogleBusy(false);
    }
  };

  const backToStart = () => {
    setOtpStep('idle');
    setChallengeToken(null);
    setOtpCode('');
    resetMessages();
  };

  return (
    <div className="max-w-md mx-auto px-4 sm:px-6 py-14">
      <div className="bg-white border border-[#DDD9CC] rounded-lg p-8">
        <h1 className="font-display text-3xl font-semibold text-[#1A211D]">Sign in</h1>
        <p className="mt-1.5 text-sm text-[#4E5A52]">
          Access your AgriSync workspace with password, one-time email code, or a linked Google account.
        </p>

        {otpStep === 'idle' && (
          <div className="mt-6 grid grid-cols-2 rounded border border-[#DDD9CC] bg-[#F7F6F1] p-1 gap-1" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'password'}
              onClick={() => { setMode('password'); resetMessages(); }}
              className={`inline-flex items-center justify-center gap-1.5 rounded px-3 py-2 text-xs font-medium transition-colors ${
                mode === 'password' ? 'bg-white text-[#143D2B] shadow-sm border border-[#DDD9CC]' : 'text-[#4E5A52] hover:text-[#1A211D]'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" />
              Password
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'otp'}
              onClick={() => { setMode('otp'); resetMessages(); }}
              className={`inline-flex items-center justify-center gap-1.5 rounded px-3 py-2 text-xs font-medium transition-colors ${
                mode === 'otp' ? 'bg-white text-[#143D2B] shadow-sm border border-[#DDD9CC]' : 'text-[#4E5A52] hover:text-[#1A211D]'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              Email OTP
            </button>
          </div>
        )}

        {sessionNotice && (
          <div className="mt-4">
            <ErrorBanner message={sessionNotice} />
          </div>
        )}
        {serverError && (
          <div className="mt-4">
            <ErrorBanner message={serverError} />
          </div>
        )}
        {infoNotice && (
          <div role="status" className="mt-4 rounded-lg border border-[#C1D8CB] bg-[#E5EFE9] px-4 py-3 text-xs text-[#143D2B]">
            {infoNotice}
          </div>
        )}

        {otpStep !== 'idle' ? (
          <form key="otp-verify" onSubmit={onVerifyOtpSubmit} className="mt-6 space-y-4" noValidate>
            <div>
              <label htmlFor="otp-code" className={labelClass}>
                6-digit verification code ({maskedEmail || otpEmail})
              </label>
              <input
                id="otp-code"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                placeholder="000000"
                value={otpCode}
                onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                className={`${inputClass} font-mono text-lg tracking-[0.4em] text-center`}
              />
            </div>

            <button type="submit" disabled={otpBusy} className={`${primaryBtnClass} w-full`}>
              {otpBusy ? 'Verifying...' : 'Verify & Sign In'}
            </button>

            <div className="flex items-center justify-between gap-2 pt-1 text-xs">
              <button type="button" onClick={backToStart} className="text-[#4E5A52] hover:text-[#143D2B] underline">
                Back to sign in
              </button>
              <button
                type="button"
                disabled={resendIn > 0 || otpBusy}
                onClick={() => void handleResendOtp()}
                className="text-[#143D2B] font-medium hover:underline disabled:opacity-50 disabled:no-underline"
              >
                {resendIn > 0 ? `Resend in ${resendIn}s` : 'Resend code'}
              </button>
            </div>
          </form>
        ) : mode === 'password' ? (
          <form key="password-login" onSubmit={handleSubmit(onPasswordSubmit)} className="mt-6 space-y-4" noValidate>
            <div>
              <label htmlFor="login-email" className={labelClass}>Email address</label>
              <input
                id="login-email"
                type="email"
                autoComplete="email"
                className={inputClass}
                {...register('email', { required: 'Email is required.' })}
              />
              {errors.email && <p className="mt-1 text-xs text-[#9E2626]">{errors.email.message}</p>}
            </div>

            <div>
              <label htmlFor="login-password" className={labelClass}>Password</label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                className={inputClass}
                {...register('password', { required: 'Password is required.' })}
              />
              {errors.password && <p className="mt-1 text-xs text-[#9E2626]">{errors.password.message}</p>}
            </div>

            <button type="submit" disabled={isSubmitting} className={`${primaryBtnClass} w-full`}>
              {isSubmitting ? 'Signing in...' : 'Sign in'}
            </button>
          </form>
        ) : (
          <form key="otp-request" onSubmit={onSendLoginOtp} className="mt-6 space-y-4" noValidate>
            <div>
              <label htmlFor="otp-email" className={labelClass}>Registered email address</label>
              <input
                id="otp-email"
                type="email"
                autoComplete="email"
                value={otpEmail}
                onChange={(e) => setOtpEmail(e.target.value)}
                placeholder="you@example.com"
                className={inputClass}
              />
              <p className="mt-1.5 text-xs text-[#4E5A52]">
                We&apos;ll send a single-use 6-digit code that expires in 5 minutes.
              </p>
            </div>

            <button type="submit" disabled={otpBusy} className={`${primaryBtnClass} w-full`}>
              {otpBusy ? 'Sending code...' : 'Send One-Time Code'}
            </button>
          </form>
        )}

        {otpStep === 'idle' && (
          <div className="mt-6 space-y-3">
            <div className="relative flex items-center py-1">
              <div className="flex-grow border-t border-[#EFECE3]" />
              <span className="shrink-0 mx-3 text-xs text-[#7A847D]">or continue with Google</span>
              <div className="flex-grow border-t border-[#EFECE3]" />
            </div>

            <div>
              <label htmlFor="google-role" className={labelClass}>
                Role for first-time Google sign-up
              </label>
              <select
                id="google-role"
                value={googleRole}
                onChange={(e) => setGoogleRole(e.target.value as Exclude<RoleName, 'ADMIN'>)}
                className={inputClass}
              >
                <option value="FARMER">Farmer</option>
                <option value="MACHINERY_OWNER">Machinery Owner</option>
                <option value="VEHICLE_OWNER">Vehicle Owner</option>
              </select>
            </div>

            <GoogleSignInButton
              onCredential={handleGoogleCredential}
              text="continue_with"
              disabled={googleBusy}
            />
            {googleBusy && (
              <button type="button" disabled className={`${secondaryBtnClass} w-full`}>
                Connecting Google account...
              </button>
            )}
          </div>
        )}

        <p className="mt-6 text-sm text-[#4E5A52] text-center">
          New to AgriSync?{' '}
          <Link to="/register" className="text-[#143D2B] font-medium hover:underline">
            Create an account
          </Link>
        </p>
      </div>
    </div>
  );
}
