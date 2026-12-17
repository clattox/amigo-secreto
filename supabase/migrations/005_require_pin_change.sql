-- Opción por evento: exigir (o no) que cada participante cambie su PIN temporal
-- la primera vez que entra. DEFAULT TRUE = comportamiento actual, nada cambia
-- para los eventos existentes.

ALTER TABLE events
  ADD COLUMN IF NOT EXISTS require_pin_change BOOLEAN NOT NULL DEFAULT TRUE;
