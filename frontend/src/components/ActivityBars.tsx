import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import type { DashboardData } from '../types/dashboard'
import { t } from '../services/i18n'

export default function ActivityBars({ points, showDay }: {
  points: DashboardData['analysis_activity']; showDay: (value: string) => string
}) {
  return <ResponsiveContainer width="100%" height="100%">
    <BarChart data={points} margin={{ top: 12, right: 12, left: 0, bottom: 0 }}>
      <CartesianGrid vertical={false} stroke="#253247" strokeDasharray="4 4" />
      <XAxis dataKey="date" tickFormatter={showDay} stroke="#98a8bc" tickLine={false} tickMargin={10} fontSize={12} minTickGap={25} />
      <YAxis allowDecimals={false} width={36} stroke="#98a8bc" axisLine={false} tickLine={false} fontSize={12} />
      <Tooltip labelFormatter={label => showDay(String(label))} contentStyle={{ background: '#141e2d', border: '1px solid #334158', borderRadius: 8 }} cursor={{ fill: '#203248' }} />
      <Bar dataKey="count" name={t('Completed analyses')} fill="#45e0bc" radius={[4, 4, 0, 0]} maxBarSize={38} />
    </BarChart>
  </ResponsiveContainer>
}
