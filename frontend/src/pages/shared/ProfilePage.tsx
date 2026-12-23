import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { Link2, ShieldCheck, Unlink } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';
import { apiClient, extractApiError } from '../../lib/apiClient';
import type { ApiEnvelope, AuthResponse, UserProfile } from '../../types/api';
import { LocationCascadeSelect } from '../../components/LocationCascadeSelect';
import { GoogleSignInButton } from '../../components/GoogleSignInButton';
import {
  ErrorBanner, PageHeader, StatusBadge, dangerBtnClass, inputClass, labelClass, primaryBtnClass, secondaryBtnClass,
} from '../../components/ui/Primitives';

interface ProfileForm {
  fullName: string;
  phone: string;
  addressLine: string;
  organizationName: string;
  preferredLanguage: string;
}

interface PasswordForm {
  currentPassword: string;
  newPassword: string;
}

export function ProfilePage() {
  const { user, refreshUser, updateSessionToken, linkGoogleAccount, unlinkGoogleAccount, toggleTwoFactor } = useAuth();
  const { showToast } = useToast();
  const [villageId, setVillageId] = useState<number | undefined>(user?.villageId);
  const [profileErr, setProfileErr] = useState<string | null>(null);
  const [pwErr, setPwErr] = useState<string | null>(null);
  const [securityErr, setSecurityErr] = useState<string | null>(null);
  const [securityBusy, setSecurityBusy] = useState(false);
  const [confirmDisablePw, setConfirmDisablePw] = useState('');

  const profileForm = useForm<ProfileForm>({
    defaultValues: {
      fullName: user?.fullName ?? '',
      phone: user?.phone ?? '',
      addressLine: user?.addressLine ?? '',
      organizationName: user?.organizationName ?? '',
      preferredLanguage: user?.preferredLanguage ?? 'en',
    },
  });

  const pwForm = useForm<PasswordForm>();

  const onSaveProfile = async (values: ProfileForm) => {
    setProfileErr(null);
    try {
      await apiClient.put<ApiEnvelope<UserProfile>>('/profile', { ...values, villageId });
      await refreshUser();
      showToast('Profile saved.', 'success');
    } catch (err) {
      setProfileErr(extractApiError(err).message);
    }
  };

  const onChangePassword = async (values: PasswordForm) => {
    setPwErr(null);
    try {
      const res = await apiClient.post<ApiEnvelope<AuthResponse>>('/auth/change-password', values);
      if (res.data.data.token && res.data.data.user) {
        updateSessionToken(res.data.data.token, res.data.data.user);
      }
      pwForm.reset();
      showToast('Password updated and previous tokens invalidated.', 'success');
    } catch (err) {
      setPwErr(extractApiError(err).message);
    }
  };

  const onToggleTwoFactor = async (nextEnabled: boolean) => {
    setSecurityErr(null);
    setSecurityBusy(true);
    try {
      await toggleTwoFactor(nextEnabled, nextEnabled ? undefined : confirmDisablePw);
      setConfirmDisablePw('');
      showToast(nextEnabled ? 'Two-factor Email OTP enabled.' : 'Two-factor Email OTP disabled.', 'success');
    } catch (err) {
      setSecurityErr(extractApiError(err).message);
    } finally {
      setSecurityBusy(false);
    }
  };

  const onLinkGoogle = async (idToken: string) => {
    setSecurityErr(null);
    setSecurityBusy(true);
    try {
      await linkGoogleAccount(idToken);
      showToast('Google account linked successfully.', 'success');
    } catch (err) {
      setSecurityErr(extractApiError(err).message);
    } finally {
      setSecurityBusy(false);
    }
  };

  const onUnlinkGoogle = async () => {
    setSecurityErr(null);
    setSecurityBusy(true);
    try {
      await unlinkGoogleAccount();
      showToast('Google account unlinked.', 'success');
    } catch (err) {
      setSecurityErr(extractApiError(err).message);
    } finally {
      setSecurityBusy(false);
    }
  };

  if (!user) return null;
  const hasPassword = user.hasPassword !== false;

  return (
    <div className="space-y-8">
      <PageHeader
        title="Profile & Security"
        description={`${user.email} · ${user.role.replaceAll('_', ' ')}`}
      />

      <section className="bg-white border border-[#DDD9CC] rounded-lg p-6">
        <h2 className="font-display text-xl font-semibold text-[#1A211D]">Account details</h2>
        {profileErr && <div className="mt-4"><ErrorBanner message={profileErr} /></div>}
        <form onSubmit={profileForm.handleSubmit(onSaveProfile)} className="mt-5 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className={labelClass}>Full name</label>
              <input className={inputClass} {...profileForm.register('fullName', { required: true })} />
            </div>
            <div>
              <label className={labelClass}>Phone</label>
              <input className={inputClass} {...profileForm.register('phone', { required: true })} />
            </div>
            <div>
              <label className={labelClass}>Organization / Cooperative</label>
              <input className={inputClass} {...profileForm.register('organizationName')} />
            </div>
            <div>
              <label className={labelClass}>Preferred language</label>
              <select className={inputClass} {...profileForm.register('preferredLanguage')}>
                <option value="en">English</option>
                <option value="te">Telugu</option>
              </select>
            </div>
          </div>
          <div>
            <label className={labelClass}>Address / Landmark</label>
            <input className={inputClass} {...profileForm.register('addressLine')} />
          </div>
          <div className="pt-2 border-t border-[#EFECE3]">
            <p className="text-xs text-[#4E5A52] mb-2">
              Current village: {user.villageName ? `${user.villageName}, ${user.districtName}` : 'Not set'}
            </p>
            <LocationCascadeSelect value={villageId} onChange={(id) => setVillageId(id)} />
          </div>
          <button type="submit" disabled={profileForm.formState.isSubmitting} className={primaryBtnClass}>
            Save Profile
          </button>
        </form>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-[#DDD9CC] rounded-lg p-6 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <ShieldCheck className="w-5 h-5 text-[#143D2B] mt-0.5 shrink-0" />
              <div>
                <h2 className="font-display text-xl font-semibold text-[#1A211D]">Two-factor Email OTP</h2>
                <p className="mt-1 text-xs text-[#4E5A52]">
                  Require a single-use 6-digit email verification code every time you sign in with your password.
                </p>
              </div>
            </div>
            <StatusBadge value={user.twoFactorEnabled ? 'VERIFIED' : 'PENDING'} />
          </div>

          {securityErr && <ErrorBanner message={securityErr} />}

          {user.twoFactorEnabled ? (
            <div className="space-y-3 pt-2 border-t border-[#EFECE3]">
              {hasPassword && (
                <div>
                  <label htmlFor="disable-2fa-pw" className={labelClass}>Current password to disable</label>
                  <input
                    id="disable-2fa-pw"
                    type="password"
                    value={confirmDisablePw}
                    onChange={(e) => setConfirmDisablePw(e.target.value)}
                    className={inputClass}
                    placeholder="Enter current password"
                  />
                </div>
              )}
              <button
                type="button"
                disabled={securityBusy || (hasPassword && !confirmDisablePw)}
                onClick={() => void onToggleTwoFactor(false)}
                className={dangerBtnClass}
              >
                Disable Email OTP 2FA
              </button>
            </div>
          ) : (
            <div className="pt-2 border-t border-[#EFECE3]">
              <button
                type="button"
                disabled={securityBusy}
                onClick={() => void onToggleTwoFactor(true)}
                className={primaryBtnClass}
              >
                Enable Email OTP 2FA
              </button>
            </div>
          )}
        </div>

        <div className="bg-white border border-[#DDD9CC] rounded-lg p-6 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <Link2 className="w-5 h-5 text-[#143D2B] mt-0.5 shrink-0" />
              <div>
                <h2 className="font-display text-xl font-semibold text-[#1A211D]">Google account linking</h2>
                <p className="mt-1 text-xs text-[#4E5A52]">
                  Link your Google account for direct one-click sign-in alongside password or OTP access.
                </p>
              </div>
            </div>
            <StatusBadge value={user.googleLinked ? 'VERIFIED' : 'PENDING'} />
          </div>

          {user.googleLinked ? (
            <div className="space-y-3 pt-2 border-t border-[#EFECE3]">
              <p className="text-sm text-[#1A211D]">
                Linked to <span className="font-mono text-xs">{user.googleEmail || user.email}</span>
              </p>
              <button
                type="button"
                disabled={securityBusy || !hasPassword}
                onClick={() => void onUnlinkGoogle()}
                className={secondaryBtnClass}
              >
                <Unlink className="w-3.5 h-3.5" />
                Unlink Google Account
              </button>
              {!hasPassword && (
                <p className="text-xs text-[#9A4D09]">
                  Set a password below before unlinking Google so you don&apos;t lose access to your account.
                </p>
              )}
            </div>
          ) : (
            <div className="pt-2 border-t border-[#EFECE3]">
              <GoogleSignInButton
                onCredential={onLinkGoogle}
                text="continue_with"
                disabled={securityBusy}
              />
            </div>
          )}
        </div>
      </section>

      <section className="bg-white border border-[#DDD9CC] rounded-lg p-6 max-w-xl">
        <h2 className="font-display text-xl font-semibold text-[#1A211D]">
          {hasPassword ? 'Change password' : 'Set account password'}
        </h2>
        <p className="mt-1 text-xs text-[#4E5A52]">
          Updating your password invalidates every previously issued session token.
        </p>
        {pwErr && <div className="mt-4"><ErrorBanner message={pwErr} /></div>}
        <form onSubmit={pwForm.handleSubmit(onChangePassword)} className="mt-4 space-y-4">
          {hasPassword && (
            <div>
              <label className={labelClass}>Current password</label>
              <input type="password" className={inputClass} {...pwForm.register('currentPassword', { required: hasPassword })} />
            </div>
          )}
          <div>
            <label className={labelClass}>New password (min. 8 characters)</label>
            <input type="password" className={inputClass} {...pwForm.register('newPassword', { required: true, minLength: 8 })} />
          </div>
          <button type="submit" disabled={pwForm.formState.isSubmitting} className={primaryBtnClass}>
            {hasPassword ? 'Update Password' : 'Set Password'}
          </button>
        </form>
      </section>
    </div>
  );
}
