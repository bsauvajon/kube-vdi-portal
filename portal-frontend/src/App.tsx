import Dashboard from './views/Dashboard';
import LoginGate from './auth/LoginGate';

function App() {
  return (
    <LoginGate>
      <Dashboard />
    </LoginGate>
  );
}

export default App;
