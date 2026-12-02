"""Previsão de utilização de enlace com banda de incerteza (relatório §6).

Modelo: suavização exponencial de Holt com tendência amortecida (nível + tendência), leve e online. A banda p90 é
*conformal*: vem dos erros reais observados das previsões feitas h passos atrás, e não de uma
suposição de distribuição. Toda previsão é comparada com o baseline ingênuo (persistência:
"daqui a h segundos será igual a agora"), como o relatório recomenda (§6.2).
"""

from __future__ import annotations

from collections import deque

import numpy as np


class PrevisorHolt:
    def __init__(self, horizonte: int = 10, alpha: float = 0.5, beta: float = 0.15, quantil: float = 0.9, phi: float = 0.9) -> None:
        self.h = horizonte
        self.alpha, self.beta, self.q = alpha, beta, quantil
        self._fator_h = sum(phi**i for i in range(1, horizonte + 1))  # tendência amortecida
        self.phi = phi
        self.nivel: float | None = None
        self.tendencia = 0.0
        self._pendentes: deque[tuple[int, float, float, float]] = deque()
        self.acertos_p90: deque[bool] = deque(maxlen=300)
        self.erros: deque[float] = deque(maxlen=300)
        self.erros_abs_modelo: deque[float] = deque(maxlen=300)
        self.erros_abs_ingenuo: deque[float] = deque(maxlen=300)
        self.ultimo: tuple[float, float] = (0.0, 0.0)

    def atualizar(self, passo: int, y: float) -> tuple[float, float]:
        while self._pendentes and self._pendentes[0][0] <= passo:
            alvo, pred, p90_antigo, ingenuo = self._pendentes.popleft()
            if alvo == passo:
                self.acertos_p90.append(y <= p90_antigo)
                self.erros.append(y - pred)
                self.erros_abs_modelo.append(abs(y - pred))
                self.erros_abs_ingenuo.append(abs(y - ingenuo))

        if self.nivel is None:
            self.nivel = y
        else:
            anterior = self.nivel
            self.nivel = self.alpha * y + (1 - self.alpha) * (self.nivel + self.phi * self.tendencia)
            self.tendencia = self.beta * (self.nivel - anterior) + (1 - self.beta) * self.phi * self.tendencia

        p50 = float(np.clip(self.nivel + self._fator_h * self.tendencia, 0.0, 1.5))
        if len(self.erros) >= 15:
            margem = float(np.quantile(np.asarray(self.erros), self.q))
        else:
            margem = 0.15
        p90 = float(np.clip(p50 + max(margem, 0.02), 0.0, 1.5))
        self._pendentes.append((passo + self.h, p50, p90, y))
        self.ultimo = (p50, p90)
        return p50, p90

    @property
    def mae_modelo(self) -> float | None:
        return float(np.mean(self.erros_abs_modelo)) if self.erros_abs_modelo else None

    @property
    def mae_ingenuo(self) -> float | None:
        return float(np.mean(self.erros_abs_ingenuo)) if self.erros_abs_ingenuo else None

    @property
    def cobertura_p90(self) -> float | None:
        """Fração real dos valores observados que ficaram abaixo da banda p90 prevista h passos antes (ideal ≈ 0,90)."""
        if len(self.acertos_p90) < 15:
            return None
        return float(np.mean(self.acertos_p90))
