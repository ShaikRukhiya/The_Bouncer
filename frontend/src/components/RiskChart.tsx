import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

export default function RiskChart({ history }: { history: Array<Record<string, unknown>> }) {
  const data = history.map((point, index) => ({
    activity: index + 1,
    score: Number(point.score),
  }))

  return (
    <div className="risk-chart">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data}>
          <CartesianGrid stroke="#344054" strokeDasharray="3 3" />
          <XAxis dataKey="activity" stroke="#94A3B8" />
          <YAxis domain={[0, 100]} stroke="#94A3B8" />
          <Tooltip contentStyle={{ background: '#101827', borderColor: '#344054', color: '#F8FAFC' }} />
          <Line type="monotone" dataKey="score" stroke="#14B8A6" strokeWidth={2} dot={{ r: 3 }} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  )
}
