import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { apiClient, extractApiError, registerUnauthorizedHandler, setAuthToken } from '../lib/apiClient';
import type { ApiEnvelope, AuthResponse, RoleName, UserProfile } from '../types/api';

interface RegisterPayload {
  email: string;
  password: string;
  role: Exclude<RoleName, 'ADMIN'>;
  fullName: string;
  phone: string;
  villageId?: number;
  addressLine?: string;
  organizationName?: string;
}

export interface HealthResult {
  status: 'UP' | 'DOWN';
  db: 'UP' | 'DOWN' | 'UNKNOWN';
  time?: string;
  latencyMs: number;
  lastCheckedAt: string;
  error?: string;
}

export type LoginOutcome =
  | { requiresOtp: false; user: UserProfile }
  | {
      requiresOtp: true;
      challengeToken: string;
      maskedEmail: string;
      expiresInSeconds: number;
      resendAfterSeconds: number;
    };

interface AuthContextValue {
  user: UserProfile | null;
  isAuthenticated: boolean;
  backendStatus: 'checking' | 'connected' | 'disconnected';
  healthResult: HealthResult | null;
  sessionNotice: string | null;
  clearSessionNotice: () => void;
  checkBackend: () => Promise<HealthResult>;
  login: (email: string, password: string) => Promise<LoginOutcome>;
  requestLoginOtp: (email: string) => Promise<{ maskedEmail: string; expiresInSeconds: number; resendAfterSeconds: number }>;
  verifyOtp: (payload: { email?: string; challengeToken?: string; code: string }) => Promise<UserProfile>;
  loginWithGoogle: (idToken: string, role?: Exclude<RoleName, 'ADMIN'>) => Promise<UserProfile>;
  linkGoogleAccount: (idToken: string) => Promise<UserProfile>;
  unlinkGoogleAccount: () => Promise<UserProfile>;
  toggleTwoFactor: (enabled: boolean, currentPassword?: string) => Promise<UserProfile>;
  register: (payload: RegisterPayload) => Promise<UserProfile>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
  updateSessionToken: (token: string, profile: UserProfile) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function parseHealthPayload(raw: unknown): { status: 'UP' | 'DOWN'; db: 'UP' | 'DOWN' | 'UNKNOWN'; time?: string } {
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    const nested = obj.data && typeof obj.data === 'object' ? (obj.data as Record<string, unknown>) : obj;
    const status = String(nested.status || '').toUpperCase() === 'UP' ? 'UP' : 'DOWN';
    const rawDb = String(nested.db || '').toUpperCase();
    const db = rawDb === 'UP' || rawDb === 'DOWN' ? rawDb : 'UNKNOWN';
    const time = typeof nested.time === 'string'
      ? nested.time
      : typeof nested.timestamp === 'string'
        ? nested.timestamp
        : undefined;
    return { status, db, time };
  }
  return { status: 'DOWN', db: 'UNKNOWN' };
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [backendStatus, setBackendStatus] = useState<'checking' | 'connected' | 'disconnected'>('checking');
  const [healthResult, setHealthResult] = useState<HealthResult | null>(null);
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);

  const checkBackend = useCallback(async (): Promise<HealthResult> => {
    setBackendStatus('checking');
    const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
    try {
      const res = await apiClient.get('/health', { timeout: 5000 });
      const elapsed = Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started);
      const parsed = parseHealthPayload(res.data);
      const result: HealthResult = {
        status: parsed.status,
        db: parsed.db,
        time: parsed.time,
        latencyMs: elapsed,
        lastCheckedAt: new Date().toISOString(),
      };
      setHealthResult(result);
      setBackendStatus(parsed.status === 'UP' ? 'connected' : 'disconnected');
      return result;
    } catch (err) {
      const elapsed = Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started);
      const parsedErr = extractApiError(err);
      const result: HealthResult = {
        status: 'DOWN',
        db: 'UNKNOWN',
        latencyMs: elapsed,
        lastCheckedAt: new Date().toISOString(),
        error: parsedErr.message,
      };
      setHealthResult(result);
      setBackendStatus('disconnected');
      return result;
    }
  }, []);

  useEffect(() => {
    void checkBackend();
  }, [checkBackend]);

  useEffect(() => {
    registerUnauthorizedHandler(() => {
      setUser(null);
      setAuthToken(null);
      setSessionNotice('Your session expired. Please sign in again.');
    });
  }, []);

  const commitSession = useCallback((token: string, profile: UserProfile) => {
    setAuthToken(token);
    setUser(profile);
    setBackendStatus('connected');
    setSessionNotice(null);
    return profile;
  }, []);

  const login = useCallback(async (email: string, password: string): Promise<LoginOutcome> => {
    const res = await apiClient.post<ApiEnvelope<AuthResponse>>('/auth/login', { email, password });
    const payload = res.data.data;
    if (payload.requiresOtp && payload.challengeToken) {
      return {
        requiresOtp: true,
        challengeToken: payload.challengeToken,
        maskedEmail: payload.maskedEmail ?? email,
        expiresInSeconds: payload.otpExpiresInSeconds ?? 300,
        resendAfterSeconds: payload.resendAfterSeconds ?? 60,
      };
    }
    if (!payload.token || !payload.user) {
      throw new Error('Unexpected authentication response from server.');
    }
    return { requiresOtp: false, user: commitSession(payload.token, payload.user) };
  }, [commitSession]);

  const requestLoginOtp = useCallback(async (email: string) => {
    const res = await apiClient.post<ApiEnvelope<{ maskedEmail: string; expiresInSeconds: number; resendAfterSeconds: number }>>(
      '/auth/otp/request',
      { email }
    );
    return res.data.data;
  }, []);

  const verifyOtp = useCallback(async (payload: { email?: string; challengeToken?: string; code: string }) => {
    const res = await apiClient.post<ApiEnvelope<AuthResponse>>('/auth/otp/verify', payload);
    const data = res.data.data;
    if (!data.token || !data.user) {
      throw new Error('Unexpected verification response from server.');
    }
    return commitSession(data.token, data.user);
  }, [commitSession]);

  const loginWithGoogle = useCallback(async (idToken: string, role?: Exclude<RoleName, 'ADMIN'>) => {
    const res = await apiClient.post<ApiEnvelope<AuthResponse>>('/auth/google', { idToken, role });
    const data = res.data.data;
    if (!data.token || !data.user) {
      throw new Error('Unexpected Google sign-in response from server.');
    }
    return commitSession(data.token, data.user);
  }, [commitSession]);

  const linkGoogleAccount = useCallback(async (idToken: string) => {
    const res = await apiClient.post<ApiEnvelope<UserProfile>>('/auth/google/link', { idToken });
    setUser(res.data.data);
    return res.data.data;
  }, []);

  const unlinkGoogleAccount = useCallback(async () => {
    const res = await apiClient.post<ApiEnvelope<UserProfile>>('/auth/google/unlink');
    setUser(res.data.data);
    return res.data.data;
  }, []);

  const toggleTwoFactor = useCallback(async (enabled: boolean, currentPassword?: string) => {
    const res = await apiClient.post<ApiEnvelope<UserProfile>>('/auth/otp/toggle', {
      enabled,
      currentPassword: currentPassword || undefined,
    });
    setUser(res.data.data);
    return res.data.data;
  }, []);

  const register = useCallback(async (payload: RegisterPayload) => {
    const res = await apiClient.post<ApiEnvelope<AuthResponse>>('/auth/register', payload);
    const data = res.data.data;
    if (!data.token || !data.user) {
      throw new Error('Unexpected registration response from server.');
    }
    return commitSession(data.token, data.user);
  }, [commitSession]);

  const logout = useCallback(async () => {
    try {
      await apiClient.post('/auth/logout');
    } catch {
      // Clear local session even if token already expired or server unreachable
    } finally {
      setAuthToken(null);
      setUser(null);
    }
  }, []);

  const refreshUser = useCallback(async () => {
    try {
      const res = await apiClient.get<ApiEnvelope<UserProfile>>('/auth/me');
      setUser(res.data.data);
    } catch (err) {
      const parsed = extractApiError(err);
      if (parsed.networkError) {
        setBackendStatus('disconnected');
      }
    }
  }, []);

  const updateSessionToken = useCallback((token: string, profile: UserProfile) => {
    setAuthToken(token);
    setUser(profile);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        isAuthenticated: Boolean(user),
        backendStatus,
        healthResult,
        sessionNotice,
        clearSessionNotice: () => setSessionNotice(null),
        checkBackend,
        login,
        requestLoginOtp,
        verifyOtp,
        loginWithGoogle,
        linkGoogleAccount,
        unlinkGoogleAccount,
        toggleTwoFactor,
        register,
        logout,
        refreshUser,
        updateSessionToken,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
