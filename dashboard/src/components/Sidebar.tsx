import { Link, useLocation } from 'react-router-dom'
import { useAuthStore } from '@/stores/auth'
import {
  LayoutDashboard, Shield, FileText, Activity, Bell,
  BookOpen, Code, Users, Webhook, LogOut, Sun, Moon,
  ShieldAlert, GitMerge, ClipboardList, ArrowRightLeft, BookMarked,
  FolderOpen, HeartPulse, Brain, Search, Terminal, Package, FileCode, Settings, Ban, ShieldX, ShieldCheck, Archive, Bug
} from 'lucide-react'
import { useState } from 'react'

const nav = [
  { to: '/',              label: 'Dashboard',    icon: LayoutDashboard, minRole: 'viewer'     },
  { to: '/agents',        label: 'Agents',       icon: Shield,          minRole: 'viewer'     },
  { to: '/logs',          label: 'Logs',         icon: FileText,        minRole: 'viewer'     },
  { to: '/events',        label: 'Events',       icon: Activity,        minRole: 'viewer'     },
  { to: '/alerts',        label: 'Alerts',       icon: Bell,            minRole: 'viewer'     },
  { to: '/cases',         label: 'Cases',        icon: FolderOpen,      minRole: 'viewer'     },
  { to: '/hunts',         label: 'Threat Hunts', icon: Search,          minRole: 'viewer'     },
  { to: '/ueba',          label: 'UEBA',         icon: Brain,           minRole: 'viewer'     },
  { to: '/hygiene',       label: 'Hygiene',      icon: HeartPulse,      minRole: 'viewer'     },
  { to: '/fim',           label: 'FIM',          icon: ShieldAlert,     minRole: 'viewer'     },
  { to: '/live-response', label: 'Live Response',icon: Terminal,        minRole: 'analyst'    },
  { to: '/rules',         label: 'Rules',        icon: BookOpen,        minRole: 'viewer'     },
  { to: '/correlation',   label: 'Correlation',  icon: GitMerge,        minRole: 'viewer'     },
  { to: '/decoders',      label: 'Decoders',     icon: Code,            minRole: 'viewer'     },
  { to: '/yara',          label: 'YARA',         icon: FileCode,        minRole: 'analyst'    },
  { to: '/prevention',    label: 'Prevention',   icon: Ban,             minRole: 'analyst'    },
  { to: '/malware-hashes',label: 'Malware Hashes',icon: ShieldX,        minRole: 'analyst'    },
  { to: '/malware-samples',label: 'Malware Samples',icon: Bug,         minRole: 'analyst'    },
  { to: '/policies',      label: 'Policies',     icon: ShieldCheck,     minRole: 'analyst'    },
  { to: '/artifacts',     label: 'Artifacts',    icon: Package,         minRole: 'analyst'    },
  { to: '/sop',           label: 'SOP Docs',     icon: BookMarked,      minRole: 'analyst'    },
  { to: '/handover',      label: 'Handover',     icon: ArrowRightLeft,  minRole: 'analyst'    },
  { to: '/webhooks',      label: 'Webhooks',     icon: Webhook,         minRole: 'admin'      },
  { to: '/audit-logs',    label: 'Audit Log',    icon: ClipboardList,   minRole: 'admin'      },
  { to: '/log-archive',   label: 'Log Archive',  icon: Archive,         minRole: 'admin'      },
  { to: '/settings',      label: 'Settings',     icon: Settings,        minRole: 'admin'      },
  { to: '/users',         label: 'Users',        icon: Users,           minRole: 'superadmin' },
]

export default function Sidebar() {
  const { pathname } = useLocation()
  const { user, logout, hasRole } = useAuthStore()
  const [dark, setDark] = useState(true)

  const toggleDark = () => {
    document.documentElement.classList.toggle('dark')
    setDark(!dark)
  }

  return (
    <aside className="w-56 flex-shrink-0 bg-card border-r border-border flex flex-col">
      <div className="p-4 font-bold text-lg border-b border-border">SIEM Platform</div>
      <nav className="flex-1 p-2 space-y-1 overflow-y-auto">
        {nav.filter((item) => hasRole(item.minRole)).map((item) => {
          const Icon = item.icon
          const active = pathname === item.to
          return (
            <Link key={item.to} to={item.to}
              className={`flex items-center gap-2 px-3 py-2 rounded text-sm transition-colors
                ${active ? 'bg-primary text-primary-foreground' : 'hover:bg-muted'}`}>
              <Icon size={16} />{item.label}
            </Link>
          )
        })}
      </nav>
      <div className="p-3 border-t border-border space-y-2">
        <div className="text-xs text-muted-foreground truncate">{user?.username} ({user?.role})</div>
        <div className="flex gap-2">
          <button onClick={toggleDark} className="flex-1 flex justify-center py-1 rounded hover:bg-muted">
            {dark ? <Sun size={14} /> : <Moon size={14} />}
          </button>
          <button onClick={logout} className="flex-1 flex justify-center py-1 rounded hover:bg-muted text-destructive">
            <LogOut size={14} />
          </button>
        </div>
      </div>
    </aside>
  )
}
