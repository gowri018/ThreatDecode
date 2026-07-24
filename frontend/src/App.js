import React, { Suspense, useState, useContext, createContext, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate, Link, useParams, useLocation, useNavigate } from 'react-router-dom';
import { Toaster, toast } from 'react-hot-toast';
import axios from 'axios';
import { 
  Shield, QrCode, Link as LinkIcon, FileText, History as HistoryIcon, User, Menu, X, Sun, Moon, 
  LogOut, BarChart3, Search, Filter, Eye, Download, Trash2, Calendar, Target, Brain, Globe,
  AlertTriangle, CheckCircle, Upload, Camera, Loader2, Edit2, Save, Mail, MessageSquare,
  RefreshCw, Clock, TrendingUp
} from 'lucide-react';
import { format, parseISO } from 'date-fns';

// ======================
// API SERVICE
// ======================

const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:5000';

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem('token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token');
      localStorage.removeItem('user');
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

const authAPI = {
  login: async (credentials) => {
    const response = await apiClient.post('/auth/login', credentials);
    return response.data;
  },
  register: async (userData) => {
    const response = await apiClient.post('/auth/register', userData);
    return response.data;
  },
  getProfile: async () => {
    const response = await apiClient.get('/auth/me');
    return response.data;
  }
};

const analysisAPI = {
  analyzeQR: async (imageData) => {
    const response = await apiClient.post('/analyze/qr', { image_data: imageData });
    return response.data;
  },
  analyzeURL: async (url, enableAdvanced = true) => {
    const response = await apiClient.post('/analyze/url', { url, enable_advanced_analysis: enableAdvanced });
    return response.data;
  },
  analyzeText: async (text) => {
    const response = await apiClient.post('/analyze/text', { text });
    return response.data;
  },
};

const historyAPI = {
  getHistory: async (params = {}) => {
    const { limit = 20, offset = 0, type, risk_level, days } = params;
    const queryParams = new URLSearchParams({ limit: limit.toString(), offset: offset.toString() });
    if (type) queryParams.append('type', type);
    if (risk_level) queryParams.append('risk_level', risk_level);
    if (days) queryParams.append('days', days.toString());
    const response = await apiClient.get(`/history/?${queryParams}`);
    return response.data;
  },
  deleteAnalysis: async (scanId) => {
    const response = await apiClient.delete(`/history/${scanId}`);
    return response.data;
  },
  getStatistics: async () => {
    const response = await apiClient.get('/history/stats');
    return response.data;
  },
  getRecentScans: async () => {
    const response = await apiClient.get('/history/recent');
    return response.data;
  }
};

const reportAPI = {
  getReport: async (scanId, format = 'json') => {
    const response = await apiClient.get(`/report/${scanId}?format=${format}`);
    return response.data;
  },
  exportReport: async (scanId, format = 'pdf') => {
    const response = await apiClient.get(`/report/${scanId}/export?format=${format}`, {
      responseType: format === 'pdf' ? 'blob' : 'json'
    });
    return response;
  },
};

const getRiskBadgeClass = (riskLevel) => {
  switch (riskLevel) {
    case 'HIGH': return 'status-high';
    case 'MEDIUM': return 'status-medium';
    case 'LOW': return 'status-low';
    case 'SAFE': return 'status-safe';
    default: return 'bg-gray-100 dark:bg-gray-700 text-gray-800 dark:text-gray-200 px-2 py-1 rounded-full text-xs font-medium';
  }
};

// ======================
// CONTEXTS
// ======================

const AuthContext = createContext();
const ThemeContext = createContext();

const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used within an AuthProvider');
  return context;
};

const useTheme = () => {
  const context = useContext(ThemeContext);
  if (!context) throw new Error('useTheme must be used within a ThemeProvider');
  return context;
};

const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [token, setToken] = useState(localStorage.getItem('token'));

  useEffect(() => {
    const initAuth = async () => {
      const savedToken = localStorage.getItem('token');
      const savedUser = localStorage.getItem('user');
      if (savedToken && savedUser) {
        try {
          setToken(savedToken);
          setUser(JSON.parse(savedUser));
          await authAPI.getProfile();
        } catch (error) {
          logout();
        }
      }
      setLoading(false);
    };
    initAuth();
  }, []);

  const login = async (credentials) => {
    try {
      const response = await authAPI.login(credentials);
      if (response.success) {
        const { access_token, user } = response;
        localStorage.setItem('token', access_token);
        localStorage.setItem('user', JSON.stringify(user));
        setToken(access_token);
        setUser(user);
        toast.success(`Welcome back, ${user.full_name || user.username}!`);
        return { success: true };
      } else {
        toast.error(response.message || 'Login failed');
        return { success: false, message: response.message };
      }
    } catch (error) {
      const message = error.response?.data?.message || 'Login failed';
      toast.error(message);
      return { success: false, message };
    }
  };

  const register = async (userData) => {
    try {
      const response = await authAPI.register(userData);
      if (response.success) {
        toast.success('Registration successful! Please login.');
        return { success: true };
      } else {
        toast.error(response.message || 'Registration failed');
        return { success: false, message: response.message };
      }
    } catch (error) {
      const message = error.response?.data?.message || 'Registration failed';
      toast.error(message);
      return { success: false, message };
    }
  };

  const logout = () => {
    localStorage.removeItem('token');
    localStorage.removeItem('user');
    setToken(null);
    setUser(null);
    toast.success('Logged out successfully');
  };

  const value = {
    user, token, loading, login, register, logout,
    isAuthenticated: !!token && !!user
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

const ThemeProvider = ({ children }) => {
  const [isDark, setIsDark] = useState(() => {
    const saved = localStorage.getItem('theme');
    if (saved) return saved === 'dark';
    return window.matchMedia('(prefers-color-scheme: dark)').matches;
  });

  useEffect(() => {
    const root = window.document.documentElement;
    if (isDark) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    localStorage.setItem('theme', isDark ? 'dark' : 'light');
  }, [isDark]);

  const toggleTheme = () => setIsDark(!isDark);

  const value = { isDark, theme: isDark ? 'dark' : 'light', toggleTheme };
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
};

// ======================
// COMPONENTS
// ======================

const LoadingSpinner = ({ size = 'md', fullScreen = false, message = 'Loading...' }) => {
  const sizeClasses = { sm: 'w-4 h-4', md: 'w-8 h-8', lg: 'w-12 h-12', xl: 'w-16 h-16' };

  const Spinner = () => (
    <div className="flex flex-col items-center space-y-4">
      <div className={`${sizeClasses[size]} animate-spin`}>
        <svg className="w-full h-full text-primary-600 dark:text-primary-400" fill="none" viewBox="0 0 24 24">
          <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
          <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
        </svg>
      </div>
      {message && <p className="text-sm text-gray-600 dark:text-gray-400 animate-pulse">{message}</p>}
    </div>
  );

  if (fullScreen) {
    return (
      <div className="fixed inset-0 bg-white dark:bg-dark-900 flex items-center justify-center z-50">
        <Spinner />
      </div>
    );
  }

  return (
    <div className="flex items-center justify-center p-8">
      <Spinner />
    </div>
  );
};

const ProtectedRoute = ({ children }) => {
  const { isAuthenticated, loading } = useAuth();
  if (loading) return <LoadingSpinner fullScreen />;
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  return children;
};

const Layout = ({ children }) => {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const location = useLocation();
  const { user, logout } = useAuth();
  const { isDark, toggleTheme } = useTheme();

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'instant' });
  }, [location.pathname]);

  const navigation = [
    { name: 'Dashboard', href: '/dashboard', icon: BarChart3 },
    { name: 'QR Scanner', href: '/qr-scanner', icon: QrCode },
    { name: 'URL Analyzer', href: '/url-analyzer', icon: LinkIcon },
    { name: 'Text Analyzer', href: '/text-analyzer', icon: FileText },
    { name: 'History', href: '/history', icon: HistoryIcon },
  ];

  const isActivePath = (path) => location.pathname === path;

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-dark-900 transition-colors duration-200">
      {sidebarOpen && (
        <div className="fixed inset-0 bg-black bg-opacity-50 z-40 lg:hidden" onClick={() => setSidebarOpen(false)} />
      )}

      <div className={`fixed inset-y-0 left-0 z-50 w-64 bg-white dark:bg-dark-800 shadow-lg transform transition-transform duration-200 ease-in-out lg:translate-x-0 lg:static lg:inset-0 ${sidebarOpen ? 'translate-x-0' : '-translate-x-full'}`}>
        <div className="flex items-center justify-between h-16 px-6 border-b border-gray-200 dark:border-gray-700">
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-primary-600 rounded-lg">
              <Shield className="h-6 w-6 text-white" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-gray-900 dark:text-white">ThreatDecode</h1>
              <p className="text-xs text-gray-500 dark:text-gray-400">Security Analysis</p>
            </div>
          </div>
          <button onClick={() => setSidebarOpen(false)} className="lg:hidden p-2 rounded-md text-gray-400 hover:text-gray-500 hover:bg-gray-100 dark:hover:bg-gray-700">
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 px-4 py-6 space-y-2">
          {navigation.map((item) => {
            const Icon = item.icon;
            const isActive = isActivePath(item.href);
            return (
              <Link key={item.name} to={item.href} onClick={() => setSidebarOpen(false)}
                    className={`flex items-center px-4 py-3 text-sm font-medium rounded-lg transition-colors duration-200 ${isActive ? 'bg-primary-100 dark:bg-primary-900 text-primary-700 dark:text-primary-300 border-r-2 border-primary-600' : 'text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700'}`}>
                <Icon className={`mr-3 h-5 w-5 ${isActive ? 'text-primary-600 dark:text-primary-400' : ''}`} />
                {item.name}
              </Link>
            );
          })}
        </nav>

        <div className="px-4 py-6 border-t border-gray-200 dark:border-gray-700">
          <div className="flex items-center space-x-3 mb-4">
            <div className="p-2 bg-gray-100 dark:bg-gray-700 rounded-full">
              <User className="h-5 w-5 text-gray-600 dark:text-gray-400" />
            </div>
            <div className="flex-1 min-w-0">
              <p className="text-sm font-medium text-gray-900 dark:text-white truncate">
                {user?.full_name || user?.username || 'User'}
              </p>
              <p className="text-xs text-gray-500 dark:text-gray-400 truncate">{user?.email}</p>
            </div>
          </div>

          <div className="space-y-2">
            <button onClick={toggleTheme} className="flex items-center w-full px-4 py-2 text-sm text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700 rounded-md">
              {isDark ? <><Sun className="mr-3 h-4 w-4" />Light Mode</> : <><Moon className="mr-3 h-4 w-4" />Dark Mode</>}
            </button>
            <button onClick={logout} className="flex items-center w-full px-4 py-2 text-sm text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-900/20 rounded-md">
              <LogOut className="mr-3 h-4 w-4" />
              Logout
            </button>
          </div>
        </div>
      </div>

      <div className="lg:ml-64 flex flex-col min-h-screen">
        <div className="bg-white dark:bg-dark-800 shadow-sm border-b border-gray-200 dark:border-gray-700">
          <div className="px-4 sm:px-6 lg:px-8">
            <div className="flex justify-between items-center h-16">
              <button onClick={() => setSidebarOpen(true)} className="lg:hidden p-2 rounded-md text-gray-400 hover:text-gray-500 hover:bg-gray-100 dark:hover:bg-gray-700">
                <Menu className="h-6 w-6" />
              </button>
              <div className="flex-1 lg:flex-none">
                <h2 className="text-xl font-semibold text-gray-900 dark:text-white lg:hidden">
                  {navigation.find(item => isActivePath(item.href))?.name || 'ThreatDecode'}
                </h2>
              </div>
              <div className="flex items-center space-x-4">
                <button onClick={toggleTheme} className="hidden lg:flex p-2 text-gray-400 hover:text-gray-500 dark:hover:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700 rounded-md">
                  {isDark ? <Sun className="h-5 w-5" /> : <Moon className="h-5 w-5" />}
                </button>
                <div className="hidden lg:flex items-center space-x-3">
                  <div className="p-1.5 bg-gray-100 dark:bg-gray-700 rounded-full">
                    <User className="h-4 w-4 text-gray-600 dark:text-gray-400" />
                  </div>
                  <div className="hidden xl:block">
                    <p className="text-sm font-medium text-gray-900 dark:text-white">
                      {user?.full_name || user?.username}
                    </p>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
        <main className="flex-1 p-4 sm:p-6 lg:p-8">{children}</main>
      </div>
    </div>
  );
};

// ======================
// PAGES - Simplified versions for demo
// ======================

const Login = () => {
  const [formData, setFormData] = useState({ username: '', password: '' });
  const [loading, setLoading] = useState(false);
  const { login, isAuthenticated } = useAuth();
  const navigate = useNavigate();

  useEffect(() => {
    if (isAuthenticated) navigate('/dashboard');
  }, [isAuthenticated, navigate]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    const result = await login(formData);
    if (result.success) navigate('/dashboard');
    setLoading(false);
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 to-indigo-100 dark:from-dark-900 dark:to-dark-800 flex items-center justify-center py-12 px-4">
      <div className="max-w-md w-full space-y-8">
        <div className="text-center">
          <div className="mx-auto h-16 w-16 bg-primary-600 rounded-full flex items-center justify-center mb-4">
            <Shield className="h-8 w-8 text-white" />
          </div>
          <h2 className="text-3xl font-bold text-gray-900 dark:text-white">Welcome to ThreatDecode</h2>
          <p className="mt-2 text-sm text-gray-600 dark:text-gray-400">Sign in to your security analysis platform</p>
        </div>
        <div className="card">
          <div className="card-body">
            <form onSubmit={handleSubmit} className="space-y-6">
              <div>
                <label className="form-label">Username</label>
                <input
                  type="text"
                  required
                  value={formData.username}
                  onChange={(e) => setFormData(prev => ({...prev, username: e.target.value}))}
                  className="form-input"
                  placeholder="Enter your username"
                />
              </div>
              <div>
                <label className="form-label">Password</label>
                <input
                  type="password"
                  required
                  value={formData.password}
                  onChange={(e) => setFormData(prev => ({...prev, password: e.target.value}))}
                  className="form-input"
                  placeholder="Enter your password"
                />
              </div>
              <button type="submit" disabled={loading} className="w-full btn-primary">
                {loading ? <LoadingSpinner size="sm" /> : 'Sign In'}
              </button>
            </form>
            <div className="mt-6 text-center">
              <p className="text-sm text-gray-600 dark:text-gray-400">
                Don't have an account? <Link to="/register" className="font-medium text-primary-600 hover:text-primary-500">Sign up here</Link>
              </p>
            </div>
          </div>
        </div>
        <div className="text-center">
          <div className="bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 rounded-md p-4">
            <p className="text-sm text-blue-600 dark:text-blue-400">
              <strong>Demo:</strong> Use any username/password to explore the platform
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};

const Register = () => {
  const [formData, setFormData] = useState({ username: '', email: '', full_name: '', password: '', confirmPassword: '' });
  const [loading, setLoading] = useState(false);
  const { register, isAuthenticated } = useAuth();
  const navigate = useNavigate();

  useEffect(() => {
    if (isAuthenticated) navigate('/dashboard');
  }, [isAuthenticated, navigate]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (formData.password !== formData.confirmPassword) {
      toast.error('Passwords do not match');
      return;
    }
    setLoading(true);
    const { confirmPassword, ...registrationData } = formData;
    const result = await register(registrationData);
    if (result.success) navigate('/login');
    setLoading(false);
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 to-indigo-100 dark:from-dark-900 dark:to-dark-800 flex items-center justify-center py-12 px-4">
      <div className="max-w-md w-full space-y-8">
        <div className="text-center">
          <div className="mx-auto h-16 w-16 bg-primary-600 rounded-full flex items-center justify-center mb-4">
            <Shield className="h-8 w-8 text-white" />
          </div>
          <h2 className="text-3xl font-bold text-gray-900 dark:text-white">Join ThreatDecode</h2>
          <p className="mt-2 text-sm text-gray-600 dark:text-gray-400">Create your account to start analyzing security threats</p>
        </div>
        <div className="card">
          <div className="card-body">
            <form onSubmit={handleSubmit} className="space-y-6">
              <div>
                <label className="form-label">Full Name</label>
                <input
                  type="text"
                  required
                  value={formData.full_name}
                  onChange={(e) => setFormData(prev => ({...prev, full_name: e.target.value}))}
                  className="form-input"
                  placeholder="Enter your full name"
                />
              </div>
              <div>
                <label className="form-label">Username</label>
                <input
                  type="text"
                  required
                  value={formData.username}
                  onChange={(e) => setFormData(prev => ({...prev, username: e.target.value}))}
                  className="form-input"
                  placeholder="Choose a username"
                />
              </div>
              <div>
                <label className="form-label">Email Address</label>
                <input
                  type="email"
                  required
                  value={formData.email}
                  onChange={(e) => setFormData(prev => ({...prev, email: e.target.value}))}
                  className="form-input"
                  placeholder="Enter your email address"
                />
              </div>
              <div>
                <label className="form-label">Password</label>
                <input
                  type="password"
                  required
                  value={formData.password}
                  onChange={(e) => setFormData(prev => ({...prev, password: e.target.value}))}
                  className="form-input"
                  placeholder="Create a password"
                />
              </div>
              <div>
                <label className="form-label">Confirm Password</label>
                <input
                  type="password"
                  required
                  value={formData.confirmPassword}
                  onChange={(e) => setFormData(prev => ({...prev, confirmPassword: e.target.value}))}
                  className="form-input"
                  placeholder="Confirm your password"
                />
              </div>
              <button type="submit" disabled={loading} className="w-full btn-primary">
                {loading ? <LoadingSpinner size="sm" /> : 'Create Account'}
              </button>
            </form>
            <div className="mt-6 text-center">
              <p className="text-sm text-gray-600 dark:text-gray-400">
                Already have an account? <Link to="/login" className="font-medium text-primary-600 hover:text-primary-500">Sign in here</Link>
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

const Dashboard = () => {
  const [statistics, setStatistics] = useState(null);
  const [recentScans, setRecentScans] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const loadData = async () => {
      try {
        const [statsResponse, recentResponse] = await Promise.all([
          historyAPI.getStatistics(),
          historyAPI.getRecentScans()
        ]);
        if (statsResponse.success) setStatistics(statsResponse.statistics);
        if (recentResponse.success) setRecentScans(recentResponse.recent_scans);
      } catch (error) {
        console.error('Error loading dashboard data:', error);
      } finally {
        setLoading(false);
      }
    };
    loadData();
  }, []);

  if (loading) return <LoadingSpinner message="Loading dashboard..." />;

  const quickActions = [
    { name: 'QR Scanner', description: 'Scan QR codes for security analysis', href: '/qr-scanner', icon: QrCode, color: 'bg-blue-500 hover:bg-blue-600' },
    { name: 'URL Analyzer', description: 'Analyze URLs for phishing threats', href: '/url-analyzer', icon: LinkIcon, color: 'bg-green-500 hover:bg-green-600' },
    { name: 'Text Analyzer', description: 'Detect phishing in text messages', href: '/text-analyzer', icon: FileText, color: 'bg-purple-500 hover:bg-purple-600' },
  ];

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-3xl font-bold text-gray-900 dark:text-white">Security Dashboard</h1>
        <p className="mt-2 text-gray-600 dark:text-gray-400">Monitor your threat analysis activity and protect against phishing attacks.</p>
      </div>

      {statistics && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
          <div className="card">
            <div className="card-body text-center">
              <BarChart3 className="h-8 w-8 text-primary-500 mx-auto mb-2" />
              <p className="text-2xl font-bold text-gray-900 dark:text-white">{statistics.overview.total_scans}</p>
              <p className="text-sm text-gray-600 dark:text-gray-400">Total Scans</p>
            </div>
          </div>
          <div className="card">
            <div className="card-body text-center">
              <Shield className="h-8 w-8 text-red-500 mx-auto mb-2" />
              <p className="text-2xl font-bold text-gray-900 dark:text-white">{statistics.risk_detection.total_phishing_detected}</p>
              <p className="text-sm text-gray-600 dark:text-gray-400">Threats Detected</p>
            </div>
          </div>
          <div className="card">
            <div className="card-body text-center">
              <AlertTriangle className="h-8 w-8 text-orange-500 mx-auto mb-2" />
              <p className="text-2xl font-bold text-gray-900 dark:text-white">{statistics.risk_detection.high_risk_detections}</p>
              <p className="text-sm text-gray-600 dark:text-gray-400">High Risk</p>
            </div>
          </div>
          <div className="card">
            <div className="card-body text-center">
              <TrendingUp className="h-8 w-8 text-green-500 mx-auto mb-2" />
              <p className="text-2xl font-bold text-gray-900 dark:text-white">{statistics.overview.risk_detection_rate.toFixed(1)}%</p>
              <p className="text-sm text-gray-600 dark:text-gray-400">Detection Rate</p>
            </div>
          </div>
        </div>
      )}

      <div>
        <h2 className="text-xl font-semibold text-gray-900 dark:text-white mb-4">Quick Actions</h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {quickActions.map((action) => {
            const Icon = action.icon;
            return (
              <Link key={action.name} to={action.href} className="block group">
                <div className="card hover:shadow-lg dark:hover:shadow-dark-lg transition-all duration-200 group-hover:scale-105">
                  <div className="card-body">
                    <div className="flex items-start space-x-4">
                      <div className={`p-3 rounded-lg text-white ${action.color} transition-colors duration-200`}>
                        <Icon className="h-6 w-6" />
                      </div>
                      <div className="flex-1">
                        <h3 className="font-semibold text-gray-900 dark:text-white group-hover:text-primary-600 dark:group-hover:text-primary-400 transition-colors duration-200">
                          {action.name}
                        </h3>
                        <p className="text-sm text-gray-600 dark:text-gray-400">{action.description}</p>
                      </div>
                    </div>
                  </div>
                </div>
              </Link>
            );
          })}
        </div>
      </div>

      <div>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-xl font-semibold text-gray-900 dark:text-white">Recent Activity</h2>
          <Link to="/history" className="text-sm text-primary-600 hover:text-primary-700 dark:text-primary-400 dark:hover:text-primary-300">View all →</Link>
        </div>

        {recentScans.length === 0 ? (
          <div className="card">
            <div className="card-body text-center py-8">
              <Clock className="h-12 w-12 text-gray-400 mx-auto mb-4" />
              <p className="text-gray-600 dark:text-gray-400 mb-4">No recent scans found. Start analyzing threats to see activity here.</p>
              <Link to="/qr-scanner" className="btn-primary">Start First Scan</Link>
            </div>
          </div>
        ) : (
          <div className="card">
            <div className="card-body">
              <div className="space-y-4">
                {recentScans.slice(0, 5).map((scan) => (
                  <div key={scan.scan_id} className="flex items-center space-x-4 p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                    <div className="flex-shrink-0">
                      {scan.analysis_type === 'qr_code' && <QrCode className="h-5 w-5 text-gray-600 dark:text-gray-400" />}
                      {scan.analysis_type === 'url' && <LinkIcon className="h-5 w-5 text-gray-600 dark:text-gray-400" />}
                      {scan.analysis_type === 'text' && <FileText className="h-5 w-5 text-gray-600 dark:text-gray-400" />}
                    </div>
                    <div className="flex-1 min-w-0">
                      <p className="text-sm font-medium text-gray-900 dark:text-white truncate">{scan.original_content}</p>
                      <p className="text-xs text-gray-500 dark:text-gray-400">
                        {format(parseISO(scan.timestamp), 'MMM d, yyyy h:mm a')}
                        {scan.has_ml_analysis && <span className="ml-2 text-blue-500">• ML Enhanced</span>}
                      </p>
                    </div>
                    <div className="flex items-center space-x-3">
                      <span className={getRiskBadgeClass(scan.risk_level)}>{scan.risk_level}</span>
                      <Link to={`/report/${scan.scan_id}`} className="text-gray-400 hover:text-gray-600 dark:hover:text-gray-300" title="View Report">
                        <Eye className="h-4 w-4" />
                      </Link>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

// Simplified analyzer pages for demo
const QRScanner = () => {
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [imagePreview, setImagePreview] = useState(null);

  const handleFileSelect = async (event) => {
    const file = event.target.files[0];
    if (file) {
      const reader = new FileReader();
      reader.onload = (e) => setImagePreview(e.target.result);
      reader.readAsDataURL(file);

      try {
        setLoading(true);
        const base64 = await new Promise((resolve) => {
          const reader = new FileReader();
          reader.onload = (e) => resolve(e.target.result);
          reader.readAsDataURL(file);
        });
        const response = await analysisAPI.analyzeQR(base64);
        if (response.success) setResult(response);
      } catch (error) {
        toast.error('QR analysis failed');
      } finally {
        setLoading(false);
      }
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <div>
        <h1 className="text-3xl font-bold text-gray-900 dark:text-white flex items-center space-x-3">
          <QrCode className="h-8 w-8 text-primary-600 dark:text-primary-400" />
          <span>QR Code Scanner</span>
        </h1>
        <p className="mt-2 text-gray-600 dark:text-gray-400">Upload a QR code image to analyze for security threats and malicious content.</p>
      </div>

      <div className="card">
        <div className="card-body">
          <div className="border-2 border-dashed border-gray-300 dark:border-gray-600 rounded-lg p-8 text-center">
            {imagePreview ? (
              <div className="space-y-4">
                <img src={imagePreview} alt="QR Code Preview" className="max-h-64 mx-auto rounded-lg shadow-md" />
                <p className="text-sm text-gray-600 dark:text-gray-400">
                  QR code image loaded. {loading ? 'Analyzing...' : 'Analysis complete.'}
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="flex justify-center">
                  <div className="p-4 bg-primary-100 dark:bg-primary-900 rounded-full">
                    <Upload className="h-8 w-8 text-primary-600 dark:text-primary-400" />
                  </div>
                </div>
                <div>
                  <p className="text-lg font-medium text-gray-900 dark:text-white mb-2">Upload QR Code Image</p>
                  <p className="text-sm text-gray-600 dark:text-gray-400 mb-4">Select an image file containing a QR code</p>
                  <input type="file" accept="image/*" onChange={handleFileSelect} className="hidden" id="file-upload" />
                  <label htmlFor="file-upload" className="btn-primary cursor-pointer inline-flex items-center space-x-2">
                    <Upload className="h-4 w-4" />
                    <span>Choose File</span>
                  </label>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {loading && (
        <div className="card">
          <div className="card-body">
            <LoadingSpinner message="Analyzing QR code for security threats..." />
          </div>
        </div>
      )}

      {result && (
        <div className="space-y-6">
          <div className="card">
            <div className="card-header">
              <h3 className="text-lg font-semibold text-gray-900 dark:text-white">QR Code Content</h3>
            </div>
            <div className="card-body">
              <div className="bg-gray-50 dark:bg-gray-800 rounded-lg p-4 mb-4">
                <code className="text-sm text-gray-800 dark:text-gray-200 break-all">
                  {result.qr_content || 'No content detected'}
                </code>
              </div>
              {result.extracted_url && (
                <div className="text-sm text-gray-600 dark:text-gray-400">
                  <span className="font-medium">Detected URL:</span> {result.extracted_url}
                </div>
              )}
            </div>
          </div>

          <div className="card">
            <div className="card-header flex items-center justify-between">
              <h3 className="text-lg font-semibold text-gray-900 dark:text-white">Security Analysis</h3>
              <span className={getRiskBadgeClass(result.risk_level)}>{result.risk_level}</span>
            </div>
            <div className="card-body space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="text-center p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                  <p className="text-2xl font-bold text-gray-900 dark:text-white">{result.risk_score}</p>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Risk Score</p>
                </div>
                <div className="text-center p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                  <p className="text-2xl font-bold text-gray-900 dark:text-white">{result.confidence_score?.toFixed(1)}%</p>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Confidence</p>
                </div>
                <div className="text-center p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                  <p className="text-2xl font-bold text-gray-900 dark:text-white">{result.processing_time?.toFixed(2)}s</p>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Processing Time</p>
                </div>
              </div>

              {result.threats_detected && result.threats_detected.length > 0 ? (
                <div className="space-y-2">
                  <div className="flex items-center space-x-2 text-red-600 dark:text-red-400 mb-4">
                    <AlertTriangle className="h-5 w-5" />
                    <span className="font-medium">{result.threats_detected.length} threat{result.threats_detected.length > 1 ? 's' : ''} detected</span>
                  </div>
                  <ul className="list-disc list-inside text-sm text-gray-700 dark:text-gray-300 space-y-1">
                    {result.threats_detected.slice(0, 3).map((threat, index) => (
                      <li key={index}>{threat}</li>
                    ))}
                  </ul>
                </div>
              ) : (
                <div className="flex items-center space-x-2 text-green-600 dark:text-green-400">
                  <CheckCircle className="h-5 w-5" />
                  <span className="text-sm font-medium">No threats detected</span>
                </div>
              )}
            </div>
          </div>

          <div className="flex flex-col sm:flex-row gap-4">
            <button onClick={() => { setResult(null); setImagePreview(null); }} className="btn-primary flex-1">
              Scan Another QR Code
            </button>
            {result.scan_id && (
              <Link to={`/report/${result.scan_id}`} className="btn-outline flex-1 text-center">
                View Detailed Report
              </Link>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

const URLAnalyzer = () => {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [enableAdvanced, setEnableAdvanced] = useState(true);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!url.trim()) return;

    try {
      setLoading(true);
      const response = await analysisAPI.analyzeURL(url, enableAdvanced);
      if (response.success) setResult(response);
    } catch (error) {
      toast.error('URL analysis failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <div>
        <h1 className="text-3xl font-bold text-gray-900 dark:text-white flex items-center space-x-3">
          <LinkIcon className="h-8 w-8 text-primary-600 dark:text-primary-400" />
          <span>URL Analyzer</span>
        </h1>
        <p className="mt-2 text-gray-600 dark:text-gray-400">Analyze URLs for phishing attempts, malware, and other security threats using advanced ML detection.</p>
      </div>

      <div className="card">
        <div className="card-body">
          <form onSubmit={handleAnalyze} className="space-y-4">
            <div>
              <label className="form-label">URL to Analyze</label>
              <div className="flex space-x-3">
                <input
                  type="url"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  className="form-input flex-1"
                  placeholder="https://example.com/suspicious-link"
                  disabled={loading}
                />
                <button type="submit" disabled={loading || !url.trim()} className="btn-primary px-8 flex items-center space-x-2">
                  {loading ? <LoadingSpinner size="sm" /> : <><Shield className="h-4 w-4" /><span>Analyze</span></>}
                </button>
              </div>
            </div>

            <div className="flex items-center space-x-2 pt-2">
              <input
                type="checkbox"
                id="enableAdvanced"
                checked={enableAdvanced}
                onChange={(e) => setEnableAdvanced(e.target.checked)}
                disabled={loading}
              />
              <label htmlFor="enableAdvanced" className="text-sm text-gray-700 dark:text-gray-300">
                Enable advanced analysis (Visual similarity + Browser automation)
              </label>
            </div>
          </form>
        </div>
      </div>

      {loading && (
        <div className="card">
          <div className="card-body">
            <LoadingSpinner message={enableAdvanced ? "Performing comprehensive URL analysis (ML + Visual + Browser)..." : "Analyzing URL for security threats..."} />
          </div>
        </div>
      )}

      {result && (
        <div className="space-y-6">
          <div className="card">
            <div className="card-header">
              <h3 className="text-lg font-semibold text-gray-900 dark:text-white">URL Information</h3>
            </div>
            <div className="card-body space-y-4">
              <div>
                <span className="text-sm font-medium text-gray-600 dark:text-gray-400">Original URL:</span>
                <div className="mt-1 bg-gray-50 dark:bg-gray-800 rounded-lg p-3">
                  <code className="text-sm text-gray-800 dark:text-gray-200 break-all">{result.original_url}</code>
                </div>
              </div>
              {result.final_url && result.final_url !== result.original_url && (
                <div>
                  <span className="text-sm font-medium text-gray-600 dark:text-gray-400">Final URL (after redirects):</span>
                  <div className="mt-1 bg-gray-50 dark:bg-gray-800 rounded-lg p-3">
                    <code className="text-sm text-gray-800 dark:text-gray-200 break-all">{result.final_url}</code>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="card">
            <div className="card-header flex items-center justify-between">
              <h3 className="text-lg font-semibold text-gray-900 dark:text-white">Security Analysis</h3>
              <span className={getRiskBadgeClass(result.risk_level)}>{result.risk_level}</span>
            </div>
            <div className="card-body space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="text-center p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                  <p className="text-2xl font-bold text-gray-900 dark:text-white">{result.risk_score}</p>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Risk Score</p>
                </div>
                <div className="text-center p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                  <p className="text-2xl font-bold text-gray-900 dark:text-white">{result.confidence_score?.toFixed(1)}%</p>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Confidence</p>
                </div>
                <div className="text-center p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                  <p className="text-2xl font-bold text-gray-900 dark:text-white">{result.processing_time?.toFixed(2)}s</p>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Processing Time</p>
                </div>
              </div>

              {result.threats_detected && result.threats_detected.length > 0 ? (
                <div className="space-y-2">
                  <div className="flex items-center space-x-2 text-red-600 dark:text-red-400 mb-4">
                    <AlertTriangle className="h-5 w-5" />
                    <span className="font-medium">{result.threats_detected.length} threat{result.threats_detected.length > 1 ? 's' : ''} detected</span>
                  </div>
                  <ul className="list-disc list-inside text-sm text-gray-700 dark:text-gray-300 space-y-1">
                    {result.threats_detected.slice(0, 5).map((threat, index) => (
                      <li key={index}>{threat}</li>
                    ))}
                  </ul>
                </div>
              ) : (
                <div className="flex items-center space-x-2 text-green-600 dark:text-green-400">
                  <CheckCircle className="h-5 w-5" />
                  <span className="text-sm font-medium">No threats detected</span>
                </div>
              )}
            </div>
          </div>

          {result.ml_analysis?.performed && (
            <div className="card">
              <div className="card-header">
                <h3 className="text-lg font-semibold text-gray-900 dark:text-white flex items-center space-x-2">
                  <Brain className="h-5 w-5 text-purple-500" />
                  <span>Machine Learning Analysis</span>
                </h3>
              </div>
              <div className="card-body space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="flex items-center justify-between">
                    <span className="font-medium">ML Prediction:</span>
                    <span className={`font-bold ${result.ml_analysis.ml_prediction === 1 ? 'text-red-600 dark:text-red-400' : 'text-green-600 dark:text-green-400'}`}>
                      {result.ml_analysis.ml_prediction === 1 ? 'PHISHING' : 'LEGITIMATE'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="font-medium">ML Confidence:</span>
                    <span className="font-bold">{(result.ml_analysis.ml_confidence * 100).toFixed(1)}%</span>
                  </div>
                </div>
              </div>
            </div>
          )}

          <div className="flex flex-col sm:flex-row gap-4">
            <button onClick={() => { setResult(null); setUrl(''); }} className="btn-primary flex-1">
              Analyze Another URL
            </button>
            {result.scan_id && (
              <Link to={`/report/${result.scan_id}`} className="btn-outline flex-1 text-center">
                View Detailed Report
              </Link>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

const TextAnalyzer = () => {
  const [text, setText] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const maxLength = 10000;
  const remainingChars = maxLength - text.length;

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!text.trim()) return;

    try {
      setLoading(true);
      const response = await analysisAPI.analyzeText(text);
      if (response.success) setResult(response);
    } catch (error) {
      toast.error('Text analysis failed');
    } finally {
      setLoading(false);
    }
  };

  const loadSampleText = (sampleType) => {
    const samples = {
      phishing: "URGENT: Your account has been compromised! Click this link immediately to verify your identity: https://secure-banking-verify.com/login. You have 24 hours or your account will be permanently suspended. Act now to avoid losing access to your funds!",
      legitimate: "Thank you for your recent purchase. Your order #12345 has been processed and will ship within 2-3 business days. You can track your package using the tracking number provided in your confirmation email. If you have any questions, please contact our customer service.",
      suspicious: "Congratulations! You've been selected as a winner in our exclusive lottery! Claim your $50,000 prize by calling 1-800-WINNER now. Limited time offer - expires in 24 hours!"
    };
    setText(samples[sampleType]);
  };

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <div>
        <h1 className="text-3xl font-bold text-gray-900 dark:text-white flex items-center space-x-3">
          <FileText className="h-8 w-8 text-primary-600 dark:text-primary-400" />
          <span>Text Analyzer</span>
        </h1>
        <p className="mt-2 text-gray-600 dark:text-gray-400">Analyze text messages, emails, and content for phishing attempts and social engineering tactics using advanced ML detection.</p>
      </div>

      <div className="card">
        <div className="card-body">
          <form onSubmit={handleAnalyze} className="space-y-4">
            <div>
              <div className="flex items-center justify-between mb-2">
                <label className="form-label">Text to Analyze</label>
                <span className={`text-xs ${remainingChars < 100 ? 'text-red-500' : 'text-gray-500 dark:text-gray-400'}`}>
                  {remainingChars.toLocaleString()} characters remaining
                </span>
              </div>

              <textarea
                value={text}
                onChange={(e) => setText(e.target.value)}
                className="form-input min-h-32 resize-y"
                placeholder="Paste your text content here (email, message, SMS, etc.)..."
                disabled={loading}
                maxLength={maxLength}
              />
            </div>

            <div className="bg-gray-50 dark:bg-gray-800 rounded-lg p-4">
              <p className="text-sm font-medium text-gray-700 dark:text-gray-300 mb-3">Try sample text:</p>
              <div className="flex flex-wrap gap-2">
                <button type="button" onClick={() => loadSampleText('phishing')} className="btn-outline text-xs" disabled={loading}>
                  Phishing Example
                </button>
                <button type="button" onClick={() => loadSampleText('legitimate')} className="btn-outline text-xs" disabled={loading}>
                  Legitimate Example
                </button>
                <button type="button" onClick={() => loadSampleText('suspicious')} className="btn-outline text-xs" disabled={loading}>
                  Suspicious Example
                </button>
              </div>
            </div>

            <div className="flex justify-between items-center">
              <div className="text-xs text-gray-500 dark:text-gray-400 space-y-1">
                <p>• Supports analysis of emails, SMS, social media messages, and web content</p>
                <p>• ML-powered detection of social engineering and phishing tactics</p>
                <p>• Maximum {maxLength.toLocaleString()} characters per analysis</p>
              </div>

              <button type="submit" disabled={loading || !text.trim() || text.length > maxLength} className="btn-primary px-8 flex items-center space-x-2">
                {loading ? <LoadingSpinner size="sm" /> : <><Shield className="h-4 w-4" /><span>Analyze Text</span></>}
              </button>
            </div>
          </form>
        </div>
      </div>

      {loading && (
        <div className="card">
          <div className="card-body">
            <LoadingSpinner message="Analyzing text for phishing and social engineering tactics..." />
          </div>
        </div>
      )}

      {result && (
        <div className="space-y-6">
          <div className="card">
            <div className="card-header">
              <h3 className="text-lg font-semibold text-gray-900 dark:text-white">Analyzed Content</h3>
            </div>
            <div className="card-body">
              <div className="bg-gray-50 dark:bg-gray-800 rounded-lg p-4 max-h-48 overflow-y-auto scrollbar-thin">
                <p className="text-sm text-gray-800 dark:text-gray-200 whitespace-pre-wrap">{result.content || text}</p>
              </div>
              <div className="mt-2 text-xs text-gray-600 dark:text-gray-400">
                {result.content?.length || text.length} characters analyzed
              </div>
            </div>
          </div>

          <div className="card">
            <div className="card-header flex items-center justify-between">
              <h3 className="text-lg font-semibold text-gray-900 dark:text-white">Security Analysis</h3>
              <span className={getRiskBadgeClass(result.risk_level)}>{result.risk_level}</span>
            </div>
            <div className="card-body space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="text-center p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                  <p className="text-2xl font-bold text-gray-900 dark:text-white">{result.risk_score}</p>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Risk Score</p>
                </div>
                <div className="text-center p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                  <p className="text-2xl font-bold text-gray-900 dark:text-white">{result.confidence_score?.toFixed(1)}%</p>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Confidence</p>
                </div>
                <div className="text-center p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                  <p className="text-2xl font-bold text-gray-900 dark:text-white">{result.processing_time?.toFixed(2)}s</p>
                  <p className="text-sm text-gray-600 dark:text-gray-400">Processing Time</p>
                </div>
              </div>

              {result.threats_detected && result.threats_detected.length > 0 ? (
                <div className="space-y-2">
                  <div className="flex items-center space-x-2 text-red-600 dark:text-red-400 mb-4">
                    <AlertTriangle className="h-5 w-5" />
                    <span className="font-medium">{result.threats_detected.length} threat{result.threats_detected.length > 1 ? 's' : ''} detected</span>
                  </div>
                  <ul className="list-disc list-inside text-sm text-gray-700 dark:text-gray-300 space-y-1">
                    {result.threats_detected.slice(0, 5).map((threat, index) => (
                      <li key={index}>{threat}</li>
                    ))}
                  </ul>
                </div>
              ) : (
                <div className="flex items-center space-x-2 text-green-600 dark:text-green-400">
                  <CheckCircle className="h-5 w-5" />
                  <span className="text-sm font-medium">No threats detected</span>
                </div>
              )}
            </div>
          </div>

          <div className="flex flex-col sm:flex-row gap-4">
            <button onClick={() => { setResult(null); setText(''); }} className="btn-primary flex-1">
              Analyze More Text
            </button>
            {result.scan_id && (
              <Link to={`/report/${result.scan_id}`} className="btn-outline flex-1 text-center">
                View Detailed Report
              </Link>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

const History = () => {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [statistics, setStatistics] = useState(null);

  useEffect(() => {
    const loadData = async () => {
      try {
        const [historyResponse, statsResponse] = await Promise.all([
          historyAPI.getHistory(),
          historyAPI.getStatistics()
        ]);
        if (historyResponse.success) setScans(historyResponse.history);
        if (statsResponse.success) setStatistics(statsResponse.statistics);
      } catch (error) {
        console.error('Error loading history:', error);
      } finally {
        setLoading(false);
      }
    };
    loadData();
  }, []);

  const getAnalysisIcon = (type) => {
    switch (type) {
      case 'qr_code': return <QrCode className="h-4 w-4" />;
      case 'url': return <LinkIcon className="h-4 w-4" />;
      case 'text': return <FileText className="h-4 w-4" />;
      default: return <FileText className="h-4 w-4" />;
    }
  };

  if (loading) return <LoadingSpinner message="Loading scan history..." />;

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-3xl font-bold text-gray-900 dark:text-white flex items-center space-x-3">
          <HistoryIcon className="h-8 w-8 text-primary-600 dark:text-primary-400" />
          <span>Scan History</span>
        </h1>
        <p className="mt-2 text-gray-600 dark:text-gray-400">View and manage your security analysis history.</p>
      </div>

      {statistics && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
          <div className="card">
            <div className="card-body text-center">
              <BarChart3 className="h-8 w-8 text-primary-500 mx-auto mb-2" />
              <p className="text-2xl font-bold text-gray-900 dark:text-white">{statistics.overview.total_scans}</p>
              <p className="text-sm text-gray-600 dark:text-gray-400">Total Scans</p>
            </div>
          </div>
          <div className="card">
            <div className="card-body text-center">
              <div className="h-8 w-8 bg-red-100 dark:bg-red-900 rounded-full flex items-center justify-center mx-auto mb-2">
                <span className="text-red-600 dark:text-red-400 font-bold">!</span>
              </div>
              <p className="text-2xl font-bold text-gray-900 dark:text-white">{statistics.risk_detection.high_risk_detections}</p>
              <p className="text-sm text-gray-600 dark:text-gray-400">High Risk</p>
            </div>
          </div>
          <div className="card">
            <div className="card-body text-center">
              <div className="h-8 w-8 bg-green-100 dark:bg-green-900 rounded-full flex items-center justify-center mx-auto mb-2">
                <span className="text-green-600 dark:text-green-400 font-bold">✓</span>
              </div>
              <p className="text-2xl font-bold text-gray-900 dark:text-white">{statistics.overview.risk_detection_rate.toFixed(1)}%</p>
              <p className="text-sm text-gray-600 dark:text-gray-400">Detection Rate</p>
            </div>
          </div>
          <div className="card">
            <div className="card-body text-center">
              <Calendar className="h-8 w-8 text-primary-500 mx-auto mb-2" />
              <p className="text-sm font-bold text-gray-900 dark:text-white">
                {statistics.overview.last_scan_date ? format(parseISO(statistics.overview.last_scan_date), 'MMM d') : 'Never'}
              </p>
              <p className="text-sm text-gray-600 dark:text-gray-400">Last Scan</p>
            </div>
          </div>
        </div>
      )}

      <div className="space-y-4">
        {scans.length === 0 ? (
          <div className="card">
            <div className="card-body text-center py-12">
              <HistoryIcon className="h-12 w-12 text-gray-400 mx-auto mb-4" />
              <p className="text-gray-600 dark:text-gray-400 mb-4">No scans found. Start analyzing threats to build your history.</p>
              <Link to="/qr-scanner" className="btn-primary">Start First Scan</Link>
            </div>
          </div>
        ) : (
          scans.map((scan) => (
            <div key={scan.scan_id} className="card hover:shadow-lg dark:hover:shadow-dark-lg transition-shadow duration-200">
              <div className="card-body">
                <div className="flex items-start justify-between space-x-4">
                  <div className="flex items-start space-x-3 flex-1 min-w-0">
                    <div className="flex-shrink-0 p-2 bg-gray-100 dark:bg-gray-700 rounded-lg">
                      {getAnalysisIcon(scan.analysis_type)}
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center space-x-2 mb-1">
                        <h3 className="font-medium text-gray-900 dark:text-white capitalize">
                          {scan.analysis_type.replace('_', ' ')} Analysis
                        </h3>
                        {scan.has_ml_analysis && (
                          <span className="bg-purple-100 dark:bg-purple-900 text-purple-800 dark:text-purple-200 px-2 py-0.5 rounded-full text-xs font-medium">ML</span>
                        )}
                      </div>
                      <p className="text-sm text-gray-600 dark:text-gray-400 truncate mb-2">{scan.original_content}</p>
                      <div className="flex items-center space-x-4 text-xs text-gray-500 dark:text-gray-500">
                        <span className="flex items-center space-x-1">
                          <Calendar className="h-3 w-3" />
                          <span>{format(parseISO(scan.timestamp), 'MMM d, yyyy h:mm a')}</span>
                        </span>
                        <span>Score: {scan.risk_score}/100</span>
                        {scan.confidence_score && <span>{scan.confidence_score.toFixed(1)}% confidence</span>}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center space-x-3">
                    <span className={getRiskBadgeClass(scan.risk_level)}>{scan.risk_level}</span>
                    <Link to={`/report/${scan.scan_id}`} className="p-1 text-gray-400 hover:text-blue-600 dark:hover:text-blue-400" title="View Report">
                      <Eye className="h-4 w-4" />
                    </Link>
                  </div>
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};

const ReportView = () => {
  const { scanId } = useParams();
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [downloadingPDF, setDownloadingPDF] = useState(false);

  useEffect(() => {
    const loadReport = async () => {
      try {
        const response = await reportAPI.getReport(scanId, 'detailed');
        if (response.success) setReport(response.report);
      } catch (error) {
        console.error('Error loading report:', error);
      } finally {
        setLoading(false);
      }
    };
    loadReport();
  }, [scanId]);

  const downloadPDFReport = async () => {
    try {
      setDownloadingPDF(true);
      const response = await reportAPI.exportReport(scanId, 'pdf');

      const timestamp = new Date().toISOString().split('T')[0];
      const filename = `ThreatDecode_Report_${scanId}_${timestamp}.pdf`;

      const blob = new Blob([response.data], { type: 'application/pdf' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.URL.revokeObjectURL(url);
    } catch (error) {
      toast.error('Failed to generate PDF report');
    } finally {
      setDownloadingPDF(false);
    }
  };

  if (loading) return <LoadingSpinner message="Loading security report..." />;

  if (!report) {
    return (
      <div className="max-w-4xl mx-auto">
        <div className="card bg-red-50 dark:bg-red-900/20 border-red-200 dark:border-red-800">
          <div className="card-body text-center py-12">
            <AlertTriangle className="h-12 w-12 text-red-500 mx-auto mb-4" />
            <h2 className="text-xl font-semibold text-red-800 dark:text-red-200 mb-2">Report Not Found</h2>
            <p className="text-red-700 dark:text-red-300 mb-6">The requested report could not be found.</p>
            <Link to="/history" className="btn-primary">Back to History</Link>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="max-w-6xl mx-auto space-y-8">
      <div className="flex items-start justify-between">
        <div className="flex items-center space-x-4">
          <FileText className="h-6 w-6 text-blue-500" />
          <div>
            <h1 className="text-3xl font-bold text-gray-900 dark:text-white">Security Analysis Report</h1>
            <p className="text-gray-600 dark:text-gray-400 mt-1">
              Scan ID: {scanId} • {format(parseISO(report.timestamp), 'MMMM d, yyyy h:mm a')}
            </p>
          </div>
        </div>
        <button onClick={downloadPDFReport} disabled={downloadingPDF} className="btn-primary flex items-center space-x-2">
          {downloadingPDF ? <LoadingSpinner size="sm" /> : <Download className="h-4 w-4" />}
          <span>PDF Report</span>
        </button>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="text-xl font-semibold text-gray-900 dark:text-white flex items-center space-x-2">
            <Target className="h-5 w-5 text-primary-500" />
            <span>Executive Summary</span>
          </h2>
        </div>
        <div className="card-body">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
            <div className="text-center p-6 bg-gray-50 dark:bg-gray-800 rounded-lg">
              <div className="flex justify-center mb-3">
                <span className={getRiskBadgeClass(report.risk_level)}>{report.risk_level}</span>
              </div>
              <p className="text-3xl font-bold text-gray-900 dark:text-white mb-1">{report.risk_score}</p>
              <p className="text-sm text-gray-600 dark:text-gray-400">Risk Score</p>
            </div>
            <div className="text-center p-6 bg-gray-50 dark:bg-gray-800 rounded-lg">
              <div className="w-16 h-16 mx-auto mb-3 relative">
                <svg className="w-16 h-16 transform -rotate-90" viewBox="0 0 36 36">
                  <path
                    d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    strokeDasharray={`${report.confidence_score || 0}, 100`}
                    className="text-primary-500"
                  />
                </svg>
                <div className="absolute inset-0 flex items-center justify-center">
                  <span className="text-lg font-bold text-gray-900 dark:text-white">
                    {(report.confidence_score || 0).toFixed(0)}%
                  </span>
                </div>
              </div>
              <p className="text-sm text-gray-600 dark:text-gray-400">Confidence</p>
            </div>
            <div className="text-center p-6 bg-gray-50 dark:bg-gray-800 rounded-lg">
              <div className="flex justify-center mb-3">
                <Clock className="h-8 w-8 text-primary-500" />
              </div>
              <p className="text-3xl font-bold text-gray-900 dark:text-white mb-1">
                {(report.processing_time || 0).toFixed(2)}s
              </p>
              <p className="text-sm text-gray-600 dark:text-gray-400">Processing Time</p>
            </div>
          </div>

          <div className="bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 rounded-lg p-4">
            <div className="flex items-start space-x-3">
              <FileText className="h-6 w-6 text-blue-500" />
              <div>
                <h3 className="font-medium text-blue-800 dark:text-blue-200 capitalize">
                  {report.analysis_type.replace('_', ' ')} Analysis Complete
                </h3>
                <p className="text-sm text-blue-700 dark:text-blue-300 mt-1">
                  {report.analysis_type === 'qr_code' && 'QR code scanned and analyzed for security threats.'}
                  {report.analysis_type === 'url' && 'URL analyzed using machine learning and advanced threat detection.'}
                  {report.analysis_type === 'text' && 'Text content analyzed for phishing and social engineering tactics.'}
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="text-xl font-semibold text-gray-900 dark:text-white">Content Analysis</h2>
        </div>
        <div className="card-body space-y-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">
              {report.analysis_type === 'qr_code' && 'QR Code Content'}
              {report.analysis_type === 'url' && 'Original URL'}
              {report.analysis_type === 'text' && 'Analyzed Text'}
            </label>
            <div className="bg-gray-50 dark:bg-gray-800 rounded-lg p-4 max-h-48 overflow-y-auto scrollbar-thin">
              <code className="text-sm text-gray-800 dark:text-gray-200 break-all whitespace-pre-wrap">
                {report.original_content || 'No content available'}
              </code>
            </div>
          </div>
          {report.final_url && report.final_url !== report.original_content && (
            <div>
              <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">Final URL (After Redirects)</label>
              <div className="bg-gray-50 dark:bg-gray-800 rounded-lg p-4">
                <code className="text-sm text-gray-800 dark:text-gray-200 break-all">{report.final_url}</code>
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="text-xl font-semibold text-gray-900 dark:text-white flex items-center space-x-2">
            <Shield className="h-5 w-5 text-red-500" />
            <span>Threat Analysis</span>
          </h2>
        </div>
        <div className="card-body space-y-4">
          {report.threats_detected && report.threats_detected.length > 0 ? (
            <div className="space-y-3">
              <div className="flex items-center space-x-2 text-red-600 dark:text-red-400 mb-4">
                <AlertTriangle className="h-5 w-5" />
                <span className="font-medium">{report.threats_detected.length} threat{report.threats_detected.length > 1 ? 's' : ''} detected</span>
              </div>
              <ul className="space-y-3">
                {report.threats_detected.map((threat, index) => (
                  <li key={index} className="flex items-start space-x-3 p-3 bg-red-50 dark:bg-red-900/20 rounded-lg">
                    <div className="flex-shrink-0 w-2 h-2 bg-red-500 rounded-full mt-2"></div>
                    <span className="text-sm text-gray-700 dark:text-gray-300">{threat}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <div className="flex items-center space-x-2 text-green-600 dark:text-green-400">
              <CheckCircle className="h-5 w-5" />
              <span className="font-medium">No security threats detected</span>
            </div>
          )}
        </div>
      </div>

      {report.recommendations && report.recommendations.length > 0 && (
        <div className="card">
          <div className="card-header">
            <h2 className="text-xl font-semibold text-gray-900 dark:text-white">Security Recommendations</h2>
          </div>
          <div className="card-body">
            <ul className="space-y-4">
              {report.recommendations.map((recommendation, index) => (
                <li key={index} className="flex items-start space-x-3 p-3 bg-blue-50 dark:bg-blue-900/20 rounded-lg">
                  <div className="flex-shrink-0 w-2 h-2 bg-primary-500 rounded-full mt-2"></div>
                  <span className="text-sm text-gray-700 dark:text-gray-300">{recommendation}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      <div className="flex flex-col sm:flex-row justify-between items-center gap-4 pt-8 border-t border-gray-200 dark:border-gray-700">
        <Link to="/history" className="btn-outline">← Back to History</Link>
        <button onClick={downloadPDFReport} disabled={downloadingPDF} className="btn-primary flex items-center space-x-2">
          {downloadingPDF ? <LoadingSpinner size="sm" /> : <Download className="h-4 w-4" />}
          <span>Download PDF</span>
        </button>
      </div>
    </div>
  );
};

// ======================
// MAIN APP
// ======================

function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <Router>
          <div className="App">
            <Suspense fallback={<LoadingSpinner fullScreen />}>
              <Routes>
                <Route path="/login" element={<Login />} />
                <Route path="/register" element={<Register />} />
                <Route path="/" element={<ProtectedRoute><Layout><Dashboard /></Layout></ProtectedRoute>} />
                <Route path="/dashboard" element={<ProtectedRoute><Layout><Dashboard /></Layout></ProtectedRoute>} />
                <Route path="/qr-scanner" element={<ProtectedRoute><Layout><QRScanner /></Layout></ProtectedRoute>} />
                <Route path="/url-analyzer" element={<ProtectedRoute><Layout><URLAnalyzer /></Layout></ProtectedRoute>} />
                <Route path="/text-analyzer" element={<ProtectedRoute><Layout><TextAnalyzer /></Layout></ProtectedRoute>} />
                <Route path="/history" element={<ProtectedRoute><Layout><History /></Layout></ProtectedRoute>} />
                <Route path="/report/:scanId" element={<ProtectedRoute><Layout><ReportView /></Layout></ProtectedRoute>} />
                <Route path="*" element={<Navigate to="/dashboard" replace />} />
              </Routes>
            </Suspense>

            <Toaster
              position="top-right"
              toastOptions={{
                duration: 4000,
                style: {
                  background: 'var(--toast-bg)',
                  color: 'var(--toast-color)',
                  border: '1px solid var(--toast-border)',
                },
                success: { iconTheme: { primary: '#22c55e', secondary: 'white' } },
                error: { iconTheme: { primary: '#ef4444', secondary: 'white' } },
              }}
            />

            <style jsx global>{`
              :root {
                --toast-bg: #ffffff;
                --toast-color: #374151;
                --toast-border: #e5e7eb;
              }
              .dark {
                --toast-bg: #1f2937;
                --toast-color: #f3f4f6;
                --toast-border: #374151;
              }
            `}</style>
          </div>
        </Router>
      </AuthProvider>
    </ThemeProvider>
  );
}

export default App;