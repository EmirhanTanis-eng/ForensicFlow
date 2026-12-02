import {
  Activity, Archive, AudioLines, Blocks, BriefcaseBusiness, Database, FileSearch,
  FileText, Globe, Hash, LayoutDashboard, MemoryStick, Monitor, Settings, ShieldCheck, Usb,
} from 'lucide-react'

export const navigation = [
  { title: 'Workspace', links: [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { id: 'cases', label: 'Case Management', icon: BriefcaseBusiness },
    { id: 'evidence', label: 'Evidence Collection', icon: Archive },
    { id: 'hash', label: 'Hash Analyzer', icon: Hash },
    { id: 'file', label: 'File Analyzer', icon: FileSearch },
  ] },
  { title: 'Forensic analysis', links: [
    { id: 'windows', label: 'Windows Forensics', icon: Monitor },
    { id: 'usb', label: 'USB Forensics', icon: Usb },
    { id: 'browser', label: 'Browser Forensics', icon: Globe },
    { id: 'disk', label: 'Disk Image Analysis', icon: Database },
    { id: 'memory', label: 'Memory Forensics', icon: MemoryStick },
    { id: 'timeline', label: 'Timeline Analysis', icon: AudioLines },
    { id: 'yara', label: 'YARA Scanner', icon: Blocks },
  ] },
  { title: 'Administration', links: [
    { id: 'custody', label: 'Chain of Custody', icon: ShieldCheck },
    { id: 'reports', label: 'Report Generator', icon: FileText },
    { id: 'activity', label: 'Activity Logs', icon: Activity },
    { id: 'settings', label: 'Settings', icon: Settings },
  ] },
]

export const overview = navigation[0].links[0]
export const findPage = (id: string) => navigation.flatMap(group => group.links).find(link => link.id === id) ?? overview
