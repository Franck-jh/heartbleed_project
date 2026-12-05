const visitorCounters = document.querySelectorAll('[data-active-visitors]');

async function updateVisitorCount() {
  try {
    const response = await fetch('/api/presence', {
      headers: { Accept: 'application/json' },
      cache: 'no-store'
    });
    if (!response.ok) {
      throw new Error(`Réponse HTTP ${response.status}`);
    }

    const result = await response.json();
    if (!Number.isInteger(result.activeVisitors) || result.activeVisitors < 0) {
      throw new Error('Réponse de compteur invalide');
    }

    visitorCounters.forEach((counter) => {
      counter.textContent = String(result.activeVisitors);
    });
  } catch (error) {
    visitorCounters.forEach((counter) => {
      counter.textContent = 'indisponible';
    });
    console.error('Impossible de mettre à jour le compteur de visiteurs.', error);
  }
}

if (visitorCounters.length > 0) {
  void updateVisitorCount();
  window.setInterval(() => void updateVisitorCount(), 20_000);
}
