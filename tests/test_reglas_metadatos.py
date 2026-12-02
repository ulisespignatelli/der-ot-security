"""Verifica que model/reglas.json describe las mismas reglas que el motor del sensor."""

import json
from pathlib import Path

from sensor.engine import RULES

RAIZ = Path(__file__).resolve().parent.parent
CAMPOS_OBLIGATORIOS = ("id", "necesita", "descripcion", "falsos_positivos", "investigacion", "wireshark", "validado")


def _cargar():
    return json.loads((RAIZ / "model" / "reglas.json").read_text(encoding="utf-8"))


def test_cada_regla_del_motor_tiene_metadatos():
    ids = {r["id"] for r in _cargar()["reglas"]}
    assert ids == set(RULES), "model/reglas.json y sensor/engine.py deben describir las mismas reglas"


def test_no_hay_reglas_repetidas():
    ids = [r["id"] for r in _cargar()["reglas"]]
    assert len(ids) == len(set(ids))


def test_campos_obligatorios_completos():
    for regla in _cargar()["reglas"]:
        for campo in CAMPOS_OBLIGATORIOS:
            assert campo in regla, f"{regla.get('id')} no tiene el campo {campo}"
        assert regla["descripcion"].strip(), f"{regla['id']} tiene descripción vacía"
        assert regla["falsos_positivos"], f"{regla['id']} no lista falsos positivos"
        assert regla["investigacion"], f"{regla['id']} no tiene pasos de investigación"


def test_los_falsos_positivos_no_figuran_como_validados():
    for regla in _cargar()["reglas"]:
        assert regla["validado"] is False, f"{regla['id']} no debe marcarse como validada sin evidencia"


def test_la_necesidad_de_datos_es_coherente_con_el_motor():
    # Las reglas que el README marca como "Nada" no deben pedir una lista ni una línea base.
    sin_datos = {"R5", "R6", "R12"}
    for regla in _cargar()["reglas"]:
        if regla["id"] in sin_datos:
            assert regla["necesita"] == "nada", f"{regla['id']} debería no necesitar datos previos"
