import phonenumbers
import json
try:
    import requests
except ImportError:
    requests = None

from phonenumbers import PhoneNumberFormat, PhoneNumberType, carrier, geocoder, timezone
from phonenumbers.phonenumberutil import ValidationResult, MatchType

NUMBER_TYPE_NAMES = {
    PhoneNumberType.FIXED_LINE: "FIXED_LINE",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
    PhoneNumberType.MOBILE: "MOBILE",
    PhoneNumberType.PAGER: "PAGER",
    PhoneNumberType.PERSONAL_NUMBER: "PERSONAL_NUMBER",
    PhoneNumberType.PREMIUM_RATE: "PREMIUM_RATE",
    PhoneNumberType.SHARED_COST: "SHARED_COST",
    PhoneNumberType.TOLL_FREE: "TOLL_FREE",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.UNKNOWN: "UNKNOWN",
    PhoneNumberType.VOICEMAIL: "VOICEMAIL",
    PhoneNumberType.VOIP: "VOIP",
}

OSINT_PROVIDERS = {
    "apilayer": {
        "url": "https://api.apilayer.com/number_verification/validate",
        "headers": lambda api_key: {"apikey": api_key},
        "params": lambda phone, api_key: {"number": phone},
        "description": "API Layer Number Verification",
    },
    "numverify": {
        "url": "http://apilayer.net/api/validate",
        "headers": lambda api_key: {},
        "params": lambda phone, api_key: {"access_key": api_key, "number": phone},
        "description": "NumVerify phone validation",
    },
    "abstractapi": {
        "url": "https://phonevalidation.abstractapi.com/v1/",
        "headers": lambda api_key: {},
        "params": lambda phone, api_key: {"api_key": api_key, "phone": phone},
        "description": "AbstractAPI phone validation",
    },
}


def ethical_phone_osint_lookup(phone_number, api_key=None, provider="apilayer"):
    """Busca datos de teléfono con un servicio OSINT externo de validación.

    Usa esta función solo con permiso y para análisis ético. No intentes acceder
    a sistemas o cuentas privadas sin autorización.
    """
    if requests is None:
        print("La librería 'requests' no está instalada; no se puede consultar API externa.")
        return None

    if api_key is None:
        print("No se proporcionó API key. Solo se pueden usar datos locales.")
        return None

    provider_config = OSINT_PROVIDERS.get(provider)
    if provider_config is None:
        print(f"Proveedor externo desconocido: {provider}")
        return None

    url = provider_config["url"]
    headers = provider_config["headers"](api_key)
    params = provider_config["params"](phone_number, api_key)

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        response.raise_for_status()
        return {
            "provider": provider,
            "description": provider_config["description"],
            "result": response.json(),
        }
    except requests.RequestException as exc:
        print(f"Error en API OSINT externa ({provider}):", exc)
        return None


POSSIBLE_REASON_NAMES = {getattr(ValidationResult, name): name for name in dir(ValidationResult) if name.isupper()}
MATCH_TYPE_NAMES = {getattr(MatchType, name): name for name in dir(MatchType) if name.isupper()}


def collect_local_phone_osint(phone_number):
    region = phonenumbers.region_code_for_number(phone_number)
    metadata = None
    if region:
        metadata = phonenumbers.PhoneMetadata.metadata_for_region(region)

    osint = {
        "valid": phonenumbers.is_valid_number(phone_number),
        "possible": phonenumbers.is_possible_number(phone_number),
        "possible_reason": {
            "code": phonenumbers.is_possible_number_with_reason(phone_number),
            "name": POSSIBLE_REASON_NAMES.get(phonenumbers.is_possible_number_with_reason(phone_number), "UNKNOWN"),
        },
        "region": region,
        "country_code": phone_number.country_code,
        "national_number": phone_number.national_number,
        "national_significant_number": phonenumbers.national_significant_number(phone_number),
        "line_type": NUMBER_TYPE_NAMES.get(phonenumbers.number_type(phone_number), "UNKNOWN"),
        "carrier": {
            "es": carrier.name_for_number(phone_number, "es"),
            "en": carrier.name_for_number(phone_number, "en"),
        },
        "location": {
            "es": geocoder.description_for_number(phone_number, "es"),
            "en": geocoder.description_for_number(phone_number, "en"),
        },
        "timezones": timezone.time_zones_for_number(phone_number),
        "carrier_specific": phonenumbers.is_carrier_specific(phone_number),
        "mobile_portable_in_region": phonenumbers.is_mobile_number_portable_region(region) if region else None,
        "possible_as_mobile": phonenumbers.is_possible_number_for_type(phone_number, PhoneNumberType.MOBILE),
        "possible_as_fixed_line": phonenumbers.is_possible_number_for_type(phone_number, PhoneNumberType.FIXED_LINE),
        "possible_mobile_reason": {
            "code": phonenumbers.is_possible_number_for_type_with_reason(phone_number, PhoneNumberType.MOBILE),
            "name": POSSIBLE_REASON_NAMES.get(phonenumbers.is_possible_number_for_type_with_reason(phone_number, PhoneNumberType.MOBILE), "UNKNOWN"),
        },
        "possible_fixed_reason": {
            "code": phonenumbers.is_possible_number_for_type_with_reason(phone_number, PhoneNumberType.FIXED_LINE),
            "name": POSSIBLE_REASON_NAMES.get(phonenumbers.is_possible_number_for_type_with_reason(phone_number, PhoneNumberType.FIXED_LINE), "UNKNOWN"),
        },
        "short_number": {
            "is_possible": phonenumbers.is_possible_short_number(phone_number),
            "is_valid": phonenumbers.is_valid_short_number(phone_number),
            "is_possible_for_region": phonenumbers.is_possible_short_number_for_region(phone_number, region) if region else None,
            "is_valid_for_region": phonenumbers.is_valid_short_number_for_region(phone_number, region) if region else None,
        },
        "formats": {
            "e164": phonenumbers.format_number(phone_number, PhoneNumberFormat.E164),
            "international": phonenumbers.format_number(phone_number, PhoneNumberFormat.INTERNATIONAL),
            "national": phonenumbers.format_number(phone_number, PhoneNumberFormat.NATIONAL),
            "rfc3966": phonenumbers.format_number(phone_number, PhoneNumberFormat.RFC3966),
            "out_of_country_from_US": phonenumbers.format_out_of_country_calling_number(phone_number, "US"),
            "original_MX": phonenumbers.format_in_original_format(phone_number, "MX"),
            "mobile_dialing_MX": phonenumbers.format_number_for_mobile_dialing(phone_number, "MX", True),
            "carrier_code_55": phonenumbers.format_national_number_with_carrier_code(phone_number, "55"),
        },
        "metadata": {},
    }

    if metadata is not None:
        osint["metadata"] = {
            "international_prefix": metadata.international_prefix,
            "preferred_international_prefix": metadata.preferred_international_prefix,
            "national_prefix": metadata.national_prefix,
            "national_prefix_for_parsing": metadata.national_prefix_for_parsing,
            "national_prefix_transform_rule": metadata.national_prefix_transform_rule,
            "preferred_extn_prefix": metadata.preferred_extn_prefix,
            "no_international_dialling": metadata.no_international_dialling,
            "main_country_for_code": metadata.main_country_for_code,
            "mobile_number_portable_region": metadata.mobile_number_portable_region,
            "same_mobile_and_fixed_line_pattern": metadata.same_mobile_and_fixed_line_pattern,
            "international_formats": [(fmt.pattern, fmt.format) for fmt in metadata.intl_number_format],
            "national_formats": [(fmt.pattern, fmt.format) for fmt in metadata.number_format],
            "supported_types": [NUMBER_TYPE_NAMES.get(t, str(t)) for t in sorted(phonenumbers.supported_types_for_region(region))],
            "ndd_prefix": phonenumbers.ndd_prefix_for_region(region, True),
        }

    return osint


def print_osint_report(phone_number, provider_keys=None):
    data = collect_local_phone_osint(phone_number)
    print("\n--- OSINT ÉTICO LOCAL ---")
    print(json.dumps(data, indent=2, ensure_ascii=False))

    if not provider_keys:
        print("\nNo se consultó ninguna API externa. Proporciona provider_keys para añadir más OSINT.")
        return

    print("\n--- OSINT EXTERNO ---")
    for provider, api_key in provider_keys.items():
        print(f"\nProveedor: {provider}")
        if api_key is None:
            print("  No se proporcionó API key para este proveedor.")
            continue

        external = ethical_phone_osint_lookup(phonenumbers.format_number(phone_number, PhoneNumberFormat.E164), api_key, provider=provider)
        if external:
            print(json.dumps(external, indent=2, ensure_ascii=False))
        else:
            print("  No se obtuvieron datos de este proveedor. Revisa la API key y el proveedor.")

# Analizar un número
mi_numero = phonenumbers.parse("+525514906660", None)

# Validar
print("Número válido:", phonenumbers.is_valid_number(mi_numero))
print("Número posible:", phonenumbers.is_possible_number(mi_numero))
reason = phonenumbers.is_possible_number_with_reason(mi_numero)
print("Posible razón:", reason, "(", POSSIBLE_REASON_NAMES.get(reason, "UNKNOWN"), ")")
print("Es válido para región MX:", phonenumbers.is_valid_number_for_region(mi_numero, "MX"))
print("Es geográfico:", phonenumbers.is_number_geographical(mi_numero))
print("Es específico de operador:", phonenumbers.is_carrier_specific(mi_numero))
print("Se puede portar en MX:", phonenumbers.is_mobile_number_portable_region("MX"))
print("Código de país:", mi_numero.country_code)
print("Número nacional:", mi_numero.national_number)
print("Número nacional significativo:", phonenumbers.national_significant_number(mi_numero))
print("Región:", phonenumbers.region_code_for_number(mi_numero))
print("Región para código 52:", phonenumbers.region_code_for_country_code(52))
print("Código de país para MX:", phonenumbers.country_code_for_region("MX"))
print("Formato E.164:", phonenumbers.format_number(mi_numero, PhoneNumberFormat.E164))
print("Formato internacional:", phonenumbers.format_number(mi_numero, PhoneNumberFormat.INTERNATIONAL))
print("Formato nacional:", phonenumbers.format_number(mi_numero, PhoneNumberFormat.NATIONAL))
print("Formato RFC3966:", phonenumbers.format_number(mi_numero, PhoneNumberFormat.RFC3966))
print("Formato de llamada desde US:", phonenumbers.format_out_of_country_calling_number(mi_numero, "US"))
print("Formato en el región original (MX):", phonenumbers.format_in_original_format(mi_numero, "MX"))
print("Formato de marcación móvil:", phonenumbers.format_number_for_mobile_dialing(mi_numero, "MX", True))
print("Formato con código de operador:", phonenumbers.format_national_number_with_carrier_code(mi_numero, "55"))
print("Operador (es):", carrier.name_for_number(mi_numero, "es"))
print("Operador (en):", carrier.name_for_number(mi_numero, "en"))
print("Ubicación (es):", geocoder.description_for_number(mi_numero, "es"))
print("Ubicación (en):", geocoder.description_for_number(mi_numero, "en"))
print("Zona horaria:", ", ".join(timezone.time_zones_for_number(mi_numero)))
print("Tipo de número:", NUMBER_TYPE_NAMES.get(phonenumbers.number_type(mi_numero), "UNKNOWN"))
print("Prefijo móvil del país:", phonenumbers.country_mobile_token(mi_numero.country_code))
print("Área geográfica (longitud):", phonenumbers.length_of_geographical_area_code(mi_numero))
print("Código nacional de destino (longitud):", phonenumbers.length_of_national_destination_code(mi_numero))

metadata_mx = phonenumbers.PhoneMetadata.metadata_for_region("MX")
print("\nMetadatos de región MX:")
print("  international_prefix:", metadata_mx.international_prefix)
print("  preferred_international_prefix:", metadata_mx.preferred_international_prefix)
print("  national_prefix:", metadata_mx.national_prefix)
print("  national_prefix_for_parsing:", metadata_mx.national_prefix_for_parsing)
print("  national_prefix_transform_rule:", metadata_mx.national_prefix_transform_rule)
print("  preferred_extn_prefix:", metadata_mx.preferred_extn_prefix)
print("  no_international_dialling:", metadata_mx.no_international_dialling)
print("  main_country_for_code:", metadata_mx.main_country_for_code)
print("  mobile_number_portable_region:", metadata_mx.mobile_number_portable_region)
print("  same_mobile_and_fixed_line_pattern:", metadata_mx.same_mobile_and_fixed_line_pattern)
print("  formatos internacionales:", [(fmt.pattern, fmt.format) for fmt in metadata_mx.intl_number_format])
print("  formatos nacionales:", [(fmt.pattern, fmt.format) for fmt in metadata_mx.number_format])
print("  primer formato nacional (pattern):", metadata_mx.number_format[0].pattern, metadata_mx.number_format[0].format)
print("  tipos soportados en MX:", [NUMBER_TYPE_NAMES.get(t, str(t)) for t in sorted(phonenumbers.supported_types_for_region("MX"))])
print("  prefijo NDD MX:", phonenumbers.ndd_prefix_for_region("MX", True))
print("  es tipo geográfico (según tipo y país):", phonenumbers.is_number_type_geographical(phonenumbers.number_type(mi_numero), "MX"))
print("  posible como MOBILE:", phonenumbers.is_possible_number_for_type(mi_numero, PhoneNumberType.MOBILE))
reason_mobile = phonenumbers.is_possible_number_for_type_with_reason(mi_numero, PhoneNumberType.MOBILE)
print("  razón posible para MOBILE:", reason_mobile, "(", POSSIBLE_REASON_NAMES.get(reason_mobile, "UNKNOWN"), ")")
print("  posible como FIXED_LINE:", phonenumbers.is_possible_number_for_type(mi_numero, PhoneNumberType.FIXED_LINE))
reason_fixed = phonenumbers.is_possible_number_for_type_with_reason(mi_numero, PhoneNumberType.FIXED_LINE)
print("  razón posible para FIXED_LINE:", reason_fixed, "(", POSSIBLE_REASON_NAMES.get(reason_fixed, "UNKNOWN"), ")")

# Ejemplo de número móvil para MX
example_mobile_mx = phonenumbers.example_number_for_type("MX", PhoneNumberType.MOBILE)
print("Ejemplo móvil MX (E.164):", phonenumbers.format_number(example_mobile_mx, PhoneNumberFormat.E164))
print("Ejemplo móvil MX (internacional):", phonenumbers.format_number(example_mobile_mx, PhoneNumberFormat.INTERNATIONAL))
match = phonenumbers.is_number_match(mi_numero, phonenumbers.parse("+52 55 1343 0390", None))
print("Coincide con versión equivalente del mismo número:", match, "(", MATCH_TYPE_NAMES.get(match, "UNKNOWN"), ")")

# OSINT externo: pon tus claves reales aquí.
provider_keys = {
    "apilayer": None,    # Reemplaza None con tu API key de apilayer
    "numverify": None,   # Reemplaza None con tu API key de numverify
    "abstractapi": None, # Reemplaza None con tu API key de abstractapi
}
print_osint_report(mi_numero, provider_keys=provider_keys)
