from dataclasses import dataclass, asdict

@dataclass()
calss Alert:
    timestamp: float
    severity: str
    attack_type: str
    src_ip: str
    dst_ip: str
    details: str

    def to_dict(self) -> dict:
        return asdict(self)

 
