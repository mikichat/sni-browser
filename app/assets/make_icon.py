# 뿔 달린 자물쇠 아이콘을 도형으로 그려 app.ico(256/48/32/16)를 만드는 생성 스크립트
from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent / "app.ico"
CANVAS = 1024  # 크게 그린 뒤 줄여서 가장자리를 부드럽게 만든다
SIZES = [(256, 256), (48, 48), (32, 32), (16, 16)]

BLUE = (37, 99, 235, 255)
WHITE = (255, 255, 255, 255)
GOLD = (251, 191, 36, 255)


def px(v: float) -> int:
    """0~1 비율 좌표를 캔버스 픽셀로 바꾼다."""
    return round(v * CANVAS)


def box(x0: float, y0: float, x1: float, y1: float) -> list[int]:
    return [px(x0), px(y0), px(x1), px(y1)]


def draw_master() -> Image.Image:
    img = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # 배경 둥근 사각형
    d.rounded_rectangle(box(0, 0, 1, 1), radius=px(0.22), fill=BLUE)
    # 뿔: 밑변이 고리 윗선 아래에 있어 고리에서 솟은 것처럼 보인다
    d.polygon([(px(0.5), px(0.04)), (px(0.43), px(0.25)), (px(0.57), px(0.25))], fill=GOLD)
    # 고리: 위쪽 반원과 양쪽 다리
    d.arc(box(0.335, 0.255, 0.665, 0.585), start=180, end=360, fill=WHITE, width=px(0.07))
    d.rectangle(box(0.30, 0.42, 0.37, 0.56), fill=WHITE)
    d.rectangle(box(0.63, 0.42, 0.70, 0.56), fill=WHITE)
    # 몸통
    d.rounded_rectangle(box(0.26, 0.48, 0.74, 0.86), radius=px(0.06), fill=WHITE)
    # 열쇠구멍: 원과 아래쪽 슬롯
    d.ellipse(box(0.45, 0.58, 0.55, 0.68), fill=BLUE)
    d.rectangle(box(0.475, 0.63, 0.525, 0.76), fill=BLUE)
    return img


def main() -> None:
    master = draw_master()
    master.save(OUT, format="ICO", sizes=SIZES)
    print(f"생성 완료: {OUT}")


if __name__ == "__main__":
    main()
