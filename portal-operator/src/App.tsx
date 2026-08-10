import LoginGate from './auth/LoginGate';
import OperatorGate from './auth/OperatorGate';
import ConsoleLayout from './components/ConsoleLayout';

function App() {
  return (
    <LoginGate>
      <OperatorGate>{(identity) => <ConsoleLayout identity={identity} />}</OperatorGate>
    </LoginGate>
  );
}

export default App;
