const UNIT_PRICE_USD = 0.005;

function formatUsdPtBr(amount) {
  return `$${amount.toFixed(2).replace('.', ',')}`;
}

function calculateMonthlyCost(rawValue) {
  const trimmed = String(rawValue ?? '').trim();
  if (trimmed === '') {
    return {
      costFormatted: formatUsdPtBr(0),
      warning: 'Informe um número inteiro não negativo para estimar o custo mensal.',
    };
  }

  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return {
      costFormatted: formatUsdPtBr(0),
      warning: 'Valor inválido ou negativo. Exibindo estimativa mínima de $0,00.',
    };
  }

  const inspections = Math.floor(parsed);
  return {
    costFormatted: formatUsdPtBr(inspections * UNIT_PRICE_USD),
    warning: '',
  };
}

if (typeof document !== 'undefined') {
  const input = document.getElementById('inspections-input');
  const output = document.getElementById('calc-output');
  const warningEl = document.getElementById('calc-warning');

  const update = () => {
    if (!input || !output || !warningEl) {
      return;
    }
    const result = calculateMonthlyCost(input.value);
    output.textContent = result.costFormatted;
    if (result.warning) {
      warningEl.textContent = result.warning;
      warningEl.hidden = false;
    } else {
      warningEl.textContent = '';
      warningEl.hidden = true;
    }
  };

  if (input) {
    input.addEventListener('input', update);
    update();
  }
}
