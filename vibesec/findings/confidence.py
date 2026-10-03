from enum import StrEnum


class Confidence(StrEnum):
    POTENTIAL = "potential"
    LIKELY = "likely"
    CONFIRMED = "confirmed"
