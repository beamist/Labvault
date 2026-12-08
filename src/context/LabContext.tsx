import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { formatISODate } from '../data/seedData';
import {
  AdminAccount,
  BorrowRequest,
  Equipment,
  EquipmentCategory,
  EquipmentCondition,
  StudentAccount,
  TransactionLog,
  UserRole,
  WaitlistEntry,
} from '../types/lab';
import {
  validateAssetCode,
  validateCourseYear,
  validateFullName,
  validateMeaningfulText,
  validatePassword,
  validateRoleTitle,
  validateStudentId,
  validateUsername,
} from '../utils/validation';

export interface AppNotification {
  id: string;
  type: 'success' | 'error' | 'info';
  message: string;
}

export interface AuthStatusInfo {
  adminInitialized: boolean;
  envPasscodeActive: boolean;
  databaseMode: 'mariadb' | 'local';
}

interface ActionResult {
  ok: boolean;
  message: string;
}

interface LabContextValue {
  todayStr: string;
  authReady: boolean;
  authStatus: AuthStatusInfo;
  portalMode: UserRole | null;
  currentStudent: StudentAccount | null;
  currentAdmin: AdminAccount | null;
  students: StudentAccount[];
  equipment: Equipment[];
  requests: BorrowRequest[];
  waitlist: WaitlistEntry[];
  logs: TransactionLog[];
  overdueAutoCount: number;
  notifications: AppNotification[];

  notify: (type: AppNotification['type'], message: string) => void;
  dismissNotification: (id: string) => void;
  refreshAuthStatus: () => Promise<void>;
  loginStudent: (studentId: string, password: string) => Promise<ActionResult>;
  registerStudent: (payload: {
    studentId: string;
    fullName: string;
    courseYear: string;
    password: string;
  }) => Promise<ActionResult>;
  loginAdmin: (username: string, password: string) => Promise<ActionResult>;
  setupAdmin: (payload: {
    username: string;
    fullName: string;
    title: string;
    password: string;
  }) => Promise<ActionResult>;
  logout: () => Promise<void>;

  submitBorrowRequest: (payload: {
    equipmentId: string;
    quantity: number;
    borrowDate: string;
    returnDate: string;
    purpose: string;
  }) => Promise<ActionResult>;
  cancelPendingRequest: (requestId: string) => Promise<ActionResult>;
  joinWaitlist: (payload: {
    equipmentId: string;
    requestedQty: number;
    preferredBorrowDate: string;
    preferredReturnDate: string;
    purpose: string;
  }) => Promise<ActionResult>;
  leaveWaitlist: (waitlistId: string) => Promise<ActionResult>;

  approveRequest: (requestId: string) => Promise<ActionResult>;
  rejectRequest: (requestId: string, adminNote?: string) => Promise<ActionResult>;
  markAsBorrowed: (requestId: string) => Promise<ActionResult>;
  markAsReturned: (
    requestId: string,
    returnCondition: EquipmentCondition,
    adminNote?: string
  ) => Promise<ActionResult>;
  addEquipment: (payload: {
    assetCode: string;
    name: string;
    category: EquipmentCategory;
    specs: string;
    totalQuantity: number;
    condition: EquipmentCondition;
    location: string;
    imageUrl?: string;
  }) => Promise<ActionResult>;
  editEquipment: (
    equipmentId: string,
    payload: {
      assetCode: string;
      name: string;
      category: EquipmentCategory;
      specs: string;
      totalQuantity: number;
      availableQuantity: number;
      condition: EquipmentCondition;
      location: string;
      imageUrl?: string;
    }
  ) => Promise<ActionResult>;
  deleteEquipment: (equipmentId: string) => Promise<ActionResult>;
  toggleBlockStudent: (studentId: string, reason?: string) => Promise<ActionResult>;
  deleteStudent: (studentId: string) => Promise<ActionResult>;
  updateAdminProfile: (payload: {
    fullName: string;
    title: string;
    username: string;
  }) => Promise<ActionResult>;
  updateAdminCredentials: (payload: {
    currentPassword: string;
    newUsername: string;
    newPassword: string;
  }) => Promise<ActionResult>;
  runOverdueDetection: () => Promise<number>;
  seedSampleEquipment: () => Promise<ActionResult>;
}

const LabContext = createContext<LabContextValue | null>(null);
const AUTH_TOKEN_STORAGE_KEY = 'labvault.authToken';

interface ApiStateResponse {
  role: UserRole;
  todayStr: string;
  currentStudent?: StudentAccount;
  currentAdmin?: AdminAccount;
  students?: StudentAccount[];
  equipment: Equipment[];
  requests: BorrowRequest[];
  waitlist: WaitlistEntry[];
  logs?: TransactionLog[];
}

async function apiRequest<T>(
  url: string,
  options: {
    method?: string;
    token?: string | null;
    body?: unknown;
  } = {}
): Promise<{ ok: boolean; status: number; data: T & { error?: string; message?: string } }> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  const res = await fetch(url, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  let parsed = {} as T & { error?: string; message?: string };
  try {
    parsed = (await res.json()) as T & { error?: string; message?: string };
  } catch {
    parsed = {} as T & { error?: string; message?: string };
  }
  return { ok: res.ok, status: res.status, data: parsed };
}

export function LabProvider({ children }: { children: React.ReactNode }) {
  const [todayStr, setTodayStr] = useState(() => formatISODate(new Date()));
  const [authReady, setAuthReady] = useState(false);
  const [authStatus, setAuthStatus] = useState<AuthStatusInfo>({
    adminInitialized: true,
    envPasscodeActive: false,
    databaseMode: 'local',
  });
  const [authToken, setAuthToken] = useState<string | null>(() => {
    try {
      return window.localStorage.getItem(AUTH_TOKEN_STORAGE_KEY);
    } catch {
      return null;
    }
  });
  const [portalMode, setPortalMode] = useState<UserRole | null>(null);

  const [currentAdmin, setCurrentAdmin] = useState<AdminAccount | null>(null);
  const [currentStudent, setCurrentStudent] = useState<StudentAccount | null>(null);
  const [students, setStudents] = useState<StudentAccount[]>([]);
  const [equipment, setEquipment] = useState<Equipment[]>([]);
  const [requests, setRequests] = useState<BorrowRequest[]>([]);
  const [waitlist, setWaitlist] = useState<WaitlistEntry[]>([]);
  const [logs, setLogs] = useState<TransactionLog[]>([]);
  const [notifications, setNotifications] = useState<AppNotification[]>([]);

  const dismissNotification = useCallback((id: string) => {
    setNotifications((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const notify = useCallback((type: AppNotification['type'], message: string) => {
    const id = `notif-${Date.now()}-${Math.floor(100 + Math.random() * 900)}`;
    setNotifications((prev) => [{ id, type, message }, ...prev].slice(0, 3));
    window.setTimeout(() => {
      setNotifications((prev) => prev.filter((item) => item.id !== id));
    }, 4500);
  }, []);

  const persistAuthToken = useCallback((token: string | null) => {
    setAuthToken(token);
    try {
      if (token) {
        window.localStorage.setItem(AUTH_TOKEN_STORAGE_KEY, token);
      } else {
        window.localStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
      }
    } catch {
      // Authentication state can still be maintained in memory when storage is unavailable.
    }
  }, []);

  const clearSessionState = useCallback(() => {
    persistAuthToken(null);
    setPortalMode(null);
    setCurrentAdmin(null);
    setCurrentStudent(null);
    setStudents([]);
    setEquipment([]);
    setRequests([]);
    setWaitlist([]);
    setLogs([]);
  }, []);

  const refreshAuthStatus = useCallback(async () => {
    try {
      const res = await apiRequest<AuthStatusInfo>('/api/auth/status');
      if (res.ok) {
        setAuthStatus({
          adminInitialized: Boolean(res.data.adminInitialized),
          envPasscodeActive: Boolean(res.data.envPasscodeActive),
          databaseMode: res.data.databaseMode === 'mariadb' ? 'mariadb' : 'local',
        });
      }
    } finally {
      setAuthReady(true);
    }
  }, []);

  useEffect(() => {
    void refreshAuthStatus();
  }, [refreshAuthStatus]);

  const fetchStateWithToken = useCallback(
    async (token: string) => {
      const res = await apiRequest<ApiStateResponse>('/api/state', { token });
      if (!res.ok) {
        if (res.status === 401) {
          clearSessionState();
        }
        return false;
      }
      setTodayStr(res.data.todayStr || formatISODate(new Date()));
      setEquipment(Array.isArray(res.data.equipment) ? res.data.equipment : []);
      setRequests(Array.isArray(res.data.requests) ? res.data.requests : []);
      setWaitlist(Array.isArray(res.data.waitlist) ? res.data.waitlist : []);
      if (res.data.role === 'admin') {
        setPortalMode('admin');
        setCurrentAdmin(res.data.currentAdmin ?? null);
        setCurrentStudent(null);
        setStudents(Array.isArray(res.data.students) ? res.data.students : []);
        setLogs(Array.isArray(res.data.logs) ? res.data.logs : []);
      } else {
        setPortalMode('student');
        setCurrentStudent(res.data.currentStudent ?? null);
        setCurrentAdmin(null);
        setStudents([]);
        setLogs([]);
      }
      return true;
    },
    [clearSessionState]
  );

  const refreshState = useCallback(async () => {
    if (!authToken) return false;
    return fetchStateWithToken(authToken);
  }, [authToken, fetchStateWithToken]);

  useEffect(() => {
    if (!authToken) return;
    void fetchStateWithToken(authToken);
    const timer = window.setInterval(() => {
      void fetchStateWithToken(authToken);
    }, 15000);
    return () => window.clearInterval(timer);
  }, [authToken, fetchStateWithToken]);

  const overdueAutoCount = useMemo(
    () =>
      requests.filter(
        (r) => r.status === 'Overdue' || (r.status === 'Borrowed' && r.returnDate < todayStr)
      ).length,
    [requests, todayStr]
  );

  const loginStudent = useCallback(
    async (studentId: string, password: string): Promise<ActionResult> => {
      const cleanId = studentId.trim();
      if (!cleanId || /\s/.test(cleanId)) {
        return { ok: false, message: 'Enter a valid Student ID without spaces.' };
      }
      if (!password || password.trim().length === 0 || /\s/.test(password)) {
        return { ok: false, message: 'Password cannot be empty or contain spaces.' };
      }

      const res = await apiRequest<{ token: string; student: StudentAccount }>(
        '/api/auth/student/login',
        {
          method: 'POST',
          body: { studentId: cleanId, password },
        }
      );
      if (!res.ok || !res.data.token) {
        return { ok: false, message: res.data.error || 'Invalid Student ID or password.' };
      }

      persistAuthToken(res.data.token);
      setCurrentStudent(res.data.student);
      setPortalMode('student');
      await fetchStateWithToken(res.data.token);
      return { ok: true, message: `Welcome back, ${res.data.student.fullName}!` };
    },
    [fetchStateWithToken, persistAuthToken]
  );

  const registerStudent = useCallback(
    async (payload: {
      studentId: string;
      fullName: string;
      courseYear: string;
      password: string;
    }): Promise<ActionResult> => {
      const idCheck = validateStudentId(payload.studentId);
      if (!idCheck.valid) {
        return { ok: false, message: idCheck.message || 'Invalid Student ID.' };
      }
      const courseCheck = validateCourseYear(payload.courseYear);
      if (!courseCheck.valid) {
        return { ok: false, message: courseCheck.message || 'Invalid Course & Year.' };
      }
      const nameCheck = validateFullName(payload.fullName);
      if (!nameCheck.valid) {
        return { ok: false, message: nameCheck.message || 'Invalid Full Name.' };
      }
      const pwCheck = validatePassword(payload.password);
      if (!pwCheck.valid) {
        return { ok: false, message: pwCheck.message || 'Invalid password.' };
      }

      const res = await apiRequest<{ token: string; student: StudentAccount }>(
        '/api/auth/student/register',
        {
          method: 'POST',
          body: {
            studentId: payload.studentId.trim(),
            fullName: payload.fullName.trim().replace(/\s+/g, ' '),
            courseYear: payload.courseYear.trim().replace(/\s+/g, ' '),
            password: payload.password,
          },
        }
      );
      if (!res.ok || !res.data.token) {
        return { ok: false, message: res.data.error || 'Student registration failed.' };
      }

      persistAuthToken(res.data.token);
      setCurrentStudent(res.data.student);
      setPortalMode('student');
      await fetchStateWithToken(res.data.token);
      return { ok: true, message: 'Student account registered! Welcome to LabVault.' };
    },
    [fetchStateWithToken, persistAuthToken]
  );

  const loginAdmin = useCallback(
    async (username: string, password: string): Promise<ActionResult> => {
      const cleanUsername = username.trim().toLowerCase();
      const userCheck = validateUsername(cleanUsername);
      if (!userCheck.valid) {
        return { ok: false, message: userCheck.message || 'Enter a valid admin username.' };
      }
      if (!password || password.trim().length === 0 || /\s/.test(password)) {
        return { ok: false, message: 'Password cannot be empty or contain spaces.' };
      }

      const res = await apiRequest<{ token: string; admin: AdminAccount }>(
        '/api/auth/admin/login',
        {
          method: 'POST',
          body: { username: cleanUsername, password },
        }
      );
      if (!res.ok || !res.data.token) {
        return { ok: false, message: res.data.error || 'Invalid admin credentials.' };
      }

      persistAuthToken(res.data.token);
      setCurrentAdmin(res.data.admin);
      setPortalMode('admin');
      await fetchStateWithToken(res.data.token);
      await refreshAuthStatus();
      return { ok: true, message: 'Signed in to Admin Console.' };
    },
    [fetchStateWithToken, persistAuthToken, refreshAuthStatus]
  );

  const setupAdmin = useCallback(
    async (payload: {
      username: string;
      fullName: string;
      title: string;
      password: string;
    }): Promise<ActionResult> => {
      const uCheck = validateUsername(payload.username);
      if (!uCheck.valid) {
        return { ok: false, message: uCheck.message || 'Invalid admin username.' };
      }
      const nameCheck = validateFullName(payload.fullName, 'Custodian Full Name');
      if (!nameCheck.valid) {
        return { ok: false, message: nameCheck.message || 'Invalid full name.' };
      }
      const titleCheck = validateRoleTitle(payload.title);
      if (!titleCheck.valid) {
        return { ok: false, message: titleCheck.message || 'Invalid title.' };
      }
      const pwCheck = validatePassword(payload.password);
      if (!pwCheck.valid) {
        return { ok: false, message: pwCheck.message || 'Invalid password.' };
      }

      const res = await apiRequest<{ token: string; admin: AdminAccount }>(
        '/api/auth/setup-admin',
        {
          method: 'POST',
          body: {
            username: payload.username.trim().toLowerCase(),
            fullName: payload.fullName.trim().replace(/\s+/g, ' '),
            title: payload.title.trim().replace(/\s+/g, ' '),
            password: payload.password,
          },
        }
      );
      if (!res.ok || !res.data.token) {
        return { ok: false, message: res.data.error || 'Failed to initialize admin account.' };
      }

      persistAuthToken(res.data.token);
      setCurrentAdmin(res.data.admin);
      setPortalMode('admin');
      await fetchStateWithToken(res.data.token);
      await refreshAuthStatus();
      return { ok: true, message: 'Lab Custodian account initialized! Signed in to Admin Console.' };
    },
    [fetchStateWithToken, persistAuthToken, refreshAuthStatus]
  );

  const logout = useCallback(async () => {
    clearSessionState();
    await refreshAuthStatus();
    notify('info', 'Signed out of LabVault.');
  }, [clearSessionState, notify, refreshAuthStatus]);

  const submitBorrowRequest = useCallback(
    async (payload: {
      equipmentId: string;
      quantity: number;
      borrowDate: string;
      returnDate: string;
      purpose: string;
    }): Promise<ActionResult> => {
      if (!authToken || !currentStudent) {
        return { ok: false, message: 'You must be signed in as a student.' };
      }
      if (currentStudent.isBlocked) {
        return {
          ok: false,
          message:
            currentStudent.blockedReason ||
            'Your borrowing privileges are currently blocked due to an overdue item.',
        };
      }
      const purposeCheck = validateMeaningfulText(payload.purpose, 'Borrow Purpose', 5, 500);
      if (!purposeCheck.valid) {
        return { ok: false, message: purposeCheck.message || 'Please state a valid coursework or lab purpose.' };
      }

      const res = await apiRequest('/api/requests', {
        method: 'POST',
        token: authToken,
        body: payload,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to submit borrow request.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || 'Borrow request submitted for admin review.' };
    },
    [authToken, currentStudent, refreshState]
  );

  const cancelPendingRequest = useCallback(
    async (requestId: string): Promise<ActionResult> => {
      if (!authToken || !currentStudent) {
        return { ok: false, message: 'Student session required.' };
      }
      const res = await apiRequest(`/api/requests/${encodeURIComponent(requestId)}`, {
        method: 'DELETE',
        token: authToken,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to cancel request.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || `Request ${requestId} cancelled.` };
    },
    [authToken, currentStudent, refreshState]
  );

  const joinWaitlist = useCallback(
    async (payload: {
      equipmentId: string;
      requestedQty: number;
      preferredBorrowDate: string;
      preferredReturnDate: string;
      purpose: string;
    }): Promise<ActionResult> => {
      if (!authToken || !currentStudent) {
        return { ok: false, message: 'Student session required.' };
      }
      const purposeCheck = validateMeaningfulText(payload.purpose, 'Waitlist Purpose', 5, 500);
      if (!purposeCheck.valid) {
        return { ok: false, message: purposeCheck.message || 'Please provide a valid waitlist purpose.' };
      }

      const res = await apiRequest('/api/waitlist', {
        method: 'POST',
        token: authToken,
        body: payload,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to join waitlist.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || 'Added to waitlist.' };
    },
    [authToken, currentStudent, refreshState]
  );

  const leaveWaitlist = useCallback(
    async (waitlistId: string): Promise<ActionResult> => {
      if (!authToken || !currentStudent) {
        return { ok: false, message: 'Student session required.' };
      }
      const res = await apiRequest(`/api/waitlist/${encodeURIComponent(waitlistId)}`, {
        method: 'DELETE',
        token: authToken,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to leave waitlist.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || 'Removed from waitlist.' };
    },
    [authToken, currentStudent, refreshState]
  );

  const approveRequest = useCallback(
    async (requestId: string): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      const res = await apiRequest(`/api/requests/${encodeURIComponent(requestId)}/approve`, {
        method: 'POST',
        token: authToken,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to approve borrow request.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || `Request ${requestId} approved.` };
    },
    [authToken, currentAdmin, refreshState]
  );

  const rejectRequest = useCallback(
    async (requestId: string, adminNote?: string): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      const noteCheck = validateMeaningfulText(adminNote ?? '', 'Rejection reason', 4, 500);
      if (!noteCheck.valid) {
        return { ok: false, message: noteCheck.message || 'Provide a valid reason for rejection.' };
      }
      const res = await apiRequest(`/api/requests/${encodeURIComponent(requestId)}/reject`, {
        method: 'POST',
        token: authToken,
        body: { adminNote },
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to reject request.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || `Request ${requestId} rejected.` };
    },
    [authToken, currentAdmin, refreshState]
  );

  const markAsBorrowed = useCallback(
    async (requestId: string): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      const res = await apiRequest(`/api/requests/${encodeURIComponent(requestId)}/borrow`, {
        method: 'POST',
        token: authToken,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to mark as Borrowed.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || `${requestId} marked as Borrowed.` };
    },
    [authToken, currentAdmin, refreshState]
  );

  const markAsReturned = useCallback(
    async (
      requestId: string,
      returnCondition: EquipmentCondition,
      adminNote?: string
    ): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      const res = await apiRequest(`/api/requests/${encodeURIComponent(requestId)}/return`, {
        method: 'POST',
        token: authToken,
        body: { returnCondition, adminNote },
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to mark as Returned.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || `${requestId} marked as Returned.` };
    },
    [authToken, currentAdmin, refreshState]
  );

  const addEquipment = useCallback(
    async (payload: {
      assetCode: string;
      name: string;
      category: EquipmentCategory;
      specs: string;
      totalQuantity: number;
      condition: EquipmentCondition;
      location: string;
      imageUrl?: string;
    }): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      const codeCheck = validateAssetCode(payload.assetCode);
      if (!codeCheck.valid) return { ok: false, message: codeCheck.message || 'Invalid Asset Code.' };
      const catCheck = validateMeaningfulText(payload.category, 'Category', 2, 80);
      if (!catCheck.valid) return { ok: false, message: catCheck.message || 'Invalid Equipment Category.' };
      const nameCheck = validateMeaningfulText(payload.name, 'Equipment Name', 3, 160);
      if (!nameCheck.valid) return { ok: false, message: nameCheck.message || 'Invalid Equipment Name.' };
      const specsCheck = validateMeaningfulText(payload.specs, 'Specifications', 4, 500);
      if (!specsCheck.valid) return { ok: false, message: specsCheck.message || 'Invalid Specifications.' };
      const locCheck = validateMeaningfulText(payload.location, 'Storage Location', 3, 160);
      if (!locCheck.valid) return { ok: false, message: locCheck.message || 'Invalid Storage Location.' };

      const res = await apiRequest('/api/equipment', {
        method: 'POST',
        token: authToken,
        body: payload,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to add equipment.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || `${payload.name} added to inventory.` };
    },
    [authToken, currentAdmin, refreshState]
  );

  const editEquipment = useCallback(
    async (
      equipmentId: string,
      payload: {
        assetCode: string;
        name: string;
        category: EquipmentCategory;
        specs: string;
        totalQuantity: number;
        availableQuantity: number;
        condition: EquipmentCondition;
        location: string;
        imageUrl?: string;
      }
    ): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      const catCheck = validateMeaningfulText(payload.category, 'Category', 2, 80);
      if (!catCheck.valid) return { ok: false, message: catCheck.message || 'Invalid Equipment Category.' };
      const res = await apiRequest(`/api/equipment/${encodeURIComponent(equipmentId)}`, {
        method: 'PUT',
        token: authToken,
        body: payload,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to update equipment.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || `${payload.name} updated.` };
    },
    [authToken, currentAdmin, refreshState]
  );

  const deleteEquipment = useCallback(
    async (equipmentId: string): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      const res = await apiRequest(`/api/equipment/${encodeURIComponent(equipmentId)}`, {
        method: 'DELETE',
        token: authToken,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to delete equipment.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || 'Equipment removed from inventory.' };
    },
    [authToken, currentAdmin, refreshState]
  );

  const toggleBlockStudent = useCallback(
    async (studentId: string, reason?: string): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      const res = await apiRequest(
        `/api/students/${encodeURIComponent(studentId)}/toggle-block`,
        {
          method: 'POST',
          token: authToken,
          body: { reason },
        }
      );
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to update student status.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || 'Student status updated.' };
    },
    [authToken, currentAdmin, refreshState]
  );

  const deleteStudent = useCallback(
    async (studentId: string): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      const res = await apiRequest(`/api/students/${encodeURIComponent(studentId)}`, {
        method: 'DELETE',
        token: authToken,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to delete student.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || 'Student removed from roster.' };
    },
    [authToken, currentAdmin, refreshState]
  );

  const updateAdminProfile = useCallback(
    async (payload: {
      fullName: string;
      title: string;
      username: string;
    }): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      const nameCheck = validateFullName(payload.fullName, 'Custodian Full Name');
      if (!nameCheck.valid) {
        return { ok: false, message: nameCheck.message || 'Invalid custodian full name.' };
      }
      const titleCheck = validateRoleTitle(payload.title);
      if (!titleCheck.valid) {
        return { ok: false, message: titleCheck.message || 'Invalid custodian role title.' };
      }
      const usernameCheck = validateUsername(payload.username);
      if (!usernameCheck.valid) {
        return { ok: false, message: usernameCheck.message || 'Invalid custodian username.' };
      }

      const res = await apiRequest('/api/admin/profile', {
        method: 'PUT',
        token: authToken,
        body: payload,
      });
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to update custodian profile.' };
      }
      await refreshState();
      return { ok: true, message: res.data.message || 'Laboratory custodian profile updated.' };
    },
    [authToken, currentAdmin, refreshState]
  );

  const updateAdminCredentials = useCallback(
    async (payload: {
      currentPassword: string;
      newUsername: string;
      newPassword: string;
    }): Promise<ActionResult> => {
      if (!authToken || !currentAdmin) {
        return { ok: false, message: 'Admin authentication required.' };
      }
      if (!payload.currentPassword || payload.currentPassword.trim().length === 0 || /\s/.test(payload.currentPassword)) {
        return { ok: false, message: 'Current password cannot be empty or contain spaces.' };
      }
      const uCheck = validateUsername(payload.newUsername);
      if (!uCheck.valid) {
        return { ok: false, message: uCheck.message || 'Invalid new username.' };
      }
      const pwCheck = validatePassword(payload.newPassword);
      if (!pwCheck.valid) {
        return { ok: false, message: pwCheck.message || 'Invalid new password.' };
      }

      const res = await apiRequest<{ token?: string; admin?: AdminAccount }>(
        '/api/admin/credentials',
        {
          method: 'PUT',
          token: authToken,
          body: payload,
        }
      );
      if (!res.ok) {
        return { ok: false, message: res.data.error || 'Failed to update admin credentials.' };
      }
      const nextToken = res.data.token || authToken;
      if (res.data.token) {
        persistAuthToken(res.data.token);
      }
      if (res.data.admin) {
        setCurrentAdmin(res.data.admin);
      }
      await fetchStateWithToken(nextToken);
      return {
        ok: true,
        message: res.data.message || 'Admin login credentials updated successfully.',
      };
    },
    [authToken, currentAdmin, fetchStateWithToken, persistAuthToken]
  );

  const runOverdueDetection = useCallback(async (): Promise<number> => {
    if (!authToken || !currentAdmin) return 0;
    const res = await apiRequest<{ count?: number }>('/api/requests/scan-overdue', {
      method: 'POST',
      token: authToken,
    });
    if (!res.ok) return 0;
    await refreshState();
    return Number(res.data.count ?? 0);
  }, [authToken, currentAdmin, refreshState]);

  const seedSampleEquipment = useCallback(async (): Promise<ActionResult> => {
    if (!authToken || !currentAdmin) {
      return { ok: false, message: 'Admin authentication required.' };
    }
    const res = await apiRequest('/api/equipment/seed', {
      method: 'POST',
      token: authToken,
    });
    if (!res.ok) {
      return { ok: false, message: res.data.error || 'Failed to load sample equipment.' };
    }
    await refreshState();
    return { ok: true, message: res.data.message || 'Sample equipment loaded.' };
  }, [authToken, currentAdmin, refreshState]);

  const value: LabContextValue = {
    todayStr,
    authReady,
    authStatus,
    portalMode,
    currentStudent,
    currentAdmin,
    students,
    equipment,
    requests,
    waitlist,
    logs,
    overdueAutoCount,
    notifications,
    notify,
    dismissNotification,
    refreshAuthStatus,
    loginStudent,
    registerStudent,
    loginAdmin,
    setupAdmin,
    logout,
    submitBorrowRequest,
    cancelPendingRequest,
    joinWaitlist,
    leaveWaitlist,
    approveRequest,
    rejectRequest,
    markAsBorrowed,
    markAsReturned,
    addEquipment,
    editEquipment,
    deleteEquipment,
    toggleBlockStudent,
    deleteStudent,
    updateAdminProfile,
    updateAdminCredentials,
    runOverdueDetection,
    seedSampleEquipment,
  };

  return <LabContext.Provider value={value}>{children}</LabContext.Provider>;
}

export function useLab() {
  const ctx = useContext(LabContext);
  if (!ctx) {
    throw new Error('useLab must be used inside LabProvider');
  }
  return ctx;
}
