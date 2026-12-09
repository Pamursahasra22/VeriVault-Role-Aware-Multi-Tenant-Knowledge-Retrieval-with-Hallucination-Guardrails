"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { useRouter } from "next/navigation";

import {
  clearSessionTokens,
  getStoredRefreshToken,
  refreshAccessToken,
  setSessionTokens,
} from "@/lib/api-client";
import {
  authApi,
  type LoginPayload,
  type RegisterOrganizationPayload,
} from "@/lib/services";
import type { AuthUserProfile } from "@/types/api";

interface AuthContextValue {
  user: AuthUserProfile | null;
  loading: boolean;
  login: (payload: LoginPayload) => Promise<void>;
  registerOrganization: (payload: RegisterOrganizationPayload) => Promise<void>;
  logout: () => Promise<void>;
  logoutAllDevices: () => Promise<void>;
  refreshProfile: () => Promise<void>;
  hasPermission: (code: string) => boolean;
}

const AuthContext = createContext<AuthContextValue>({
  user: null,
  loading: true,
  login: async () => {},
  registerOrganization: async () => {},
  logout: async () => {},
  logoutAllDevices: async () => {},
  refreshProfile: async () => {},
  hasPermission: () => false,
});

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [user, setUser] = useState<AuthUserProfile | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshProfile = useCallback(async () => {
    try {
      const profile = await authApi.getMe();
      setUser(profile);
    } catch {
      clearSessionTokens();
      setUser(null);
    }
  }, []);

  useEffect(() => {
    let active = true;
    async function bootstrap() {
      const hasRefresh = getStoredRefreshToken();
      if (!hasRefresh) {
        if (active) setLoading(false);
        return;
      }
      const token = await refreshAccessToken();
      if (token && active) {
        await refreshProfile();
      }
      if (active) setLoading(false);
    }
    void bootstrap();
    return () => {
      active = false;
    };
  }, [refreshProfile]);

  const login = async (payload: LoginPayload) => {
    const tokens = await authApi.login(payload);
    setSessionTokens(tokens.access_token, tokens.refresh_token);
    const profile = await authApi.getMe();
    setUser(profile);
  };

  const registerOrganization = async (payload: RegisterOrganizationPayload) => {
    const result = await authApi.registerOrganization(payload);
    setSessionTokens(result.tokens.access_token, result.tokens.refresh_token);
    setUser(result.admin_user);
  };

  const logout = async () => {
    const refreshToken = getStoredRefreshToken();
    try {
      if (refreshToken) {
        await authApi.logout(refreshToken);
      }
    } catch {
      // Always clear local session regardless of revocation response
    } finally {
      clearSessionTokens();
      setUser(null);
      router.push("/login");
    }
  };

  const logoutAllDevices = async () => {
    try {
      await authApi.logoutAll();
    } finally {
      clearSessionTokens();
      setUser(null);
      router.push("/login");
    }
  };

  const hasPermission = useCallback(
    (code: string) => {
      if (!user) return false;
      return user.is_org_admin || user.permissions.includes(code);
    },
    [user],
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        login,
        registerOrganization,
        logout,
        logoutAllDevices,
        refreshProfile,
        hasPermission,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  return useContext(AuthContext);
}
