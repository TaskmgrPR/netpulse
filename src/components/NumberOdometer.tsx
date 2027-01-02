import React, { useMemo } from "react";

interface NumberOdometerProps {
  value: number;
  /** Minimum number of digit slots (pads leading zeros in drum mode, e.g. 5 -> "01,482") */
  minDigits?: number;
  /** "drum" renders individual recessed mechanical odometer reels; "inline" renders clean rolling numerals */
  variant?: "drum" | "inline";
  size?: "sm" | "md" | "lg" | "xl";
  /** Optional text color class for digits (inline mode or active digits in drum mode) */
  toneClassName?: string;
  /** Highlight specific digits in reserved LumenVein cyan in drum mode */
  cyanAccent?: boolean;
  className?: string;
}

const DIGITS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];

function formatWithCommas(safeValue: number, minDigits: number): Array<{ char: string; isLeadingZero: boolean }> {
  const raw = String(Math.max(0, Math.floor(Number.isFinite(safeValue) ? safeValue : 0)));
  const padded = minDigits > 0 ? raw.padStart(minDigits, "0") : raw;
  const firstNonZeroIdx = padded.search(/[1-9]/);

  const tokens: Array<{ char: string; isLeadingZero: boolean }> = [];
  const len = padded.length;

  for (let i = 0; i < len; i++) {
    const ch = padded[i];
    const isLeadingZero =
      minDigits > 0 &&
      (firstNonZeroIdx === -1 ? i < len - 1 : i < firstNonZeroIdx);

    tokens.push({ char: ch, isLeadingZero });

    const remaining = len - 1 - i;
    if (remaining > 0 && remaining % 3 === 0) {
      tokens.push({ char: ",", isLeadingZero });
    }
  }
  return tokens;
}

export const NumberOdometer: React.FC<NumberOdometerProps> = ({
  value,
  minDigits = 0,
  variant = "inline",
  size = "md",
  toneClassName = "text-[#F7F8F8]",
  cyanAccent = false,
  className = "",
}) => {
  const tokens = useMemo(() => formatWithCommas(value, minDigits), [value, minDigits]);

  const sizeStyles =
    variant === "drum"
      ? size === "xl"
        ? { slot: "w-10 h-13 text-[28px] rounded-xl", sep: "text-2xl pb-1" }
        : size === "lg"
          ? { slot: "w-9 h-12 text-[24px] rounded-lg", sep: "text-xl pb-1" }
          : size === "sm"
            ? { slot: "w-6 h-8 text-base rounded-md", sep: "text-sm pb-0.5" }
            : { slot: "w-8 h-10 text-xl rounded-lg", sep: "text-lg pb-0.5" }
      : size === "xl"
        ? { slot: "text-3xl", sep: "text-3xl" }
        : size === "lg"
          ? { slot: "text-2xl", sep: "text-2xl" }
          : size === "sm"
            ? { slot: "text-base", sep: "text-base" }
            : { slot: "text-xl", sep: "text-xl" };

  return (
    <span
      className={`inline-flex items-end font-mono-num font-bold select-none ${
        variant === "drum" ? "gap-1.5" : "gap-0"
      } ${className}`}
      aria-label={Math.max(0, Math.floor(value || 0)).toLocaleString()}
    >
      {tokens.map((tok, idx) => {
        if (tok.char === ",") {
          return (
            <span
              key={`sep-${tokens.length - idx}`}
              className={`${sizeStyles.sep} leading-none ${
                variant === "drum"
                  ? tok.isLeadingZero
                    ? "text-[#5E636B]"
                    : "text-[#8A8F98]"
                  : toneClassName
              }`}
              aria-hidden="true"
            >
              ,
            </span>
          );
        }

        const digit = Number(tok.char);
        const keyFromRight = tokens.length - idx;
        const digitColor =
          variant === "drum"
            ? tok.isLeadingZero
              ? "text-[#4D525B]"
              : cyanAccent && (keyFromRight === 2 || keyFromRight === 5)
                ? "text-cyan-300"
                : "text-[#F7F8F8]"
            : toneClassName;

        if (variant === "drum") {
          return (
            <span
              key={`drum-${keyFromRight}`}
              className={`odometer-slot relative inline-flex items-center justify-center overflow-hidden ${sizeStyles.slot}`}
              aria-hidden="true"
            >
              <span className="h-[1.1em] leading-[1.1em] overflow-hidden inline-block">
                <span
                  className={`odometer-reel flex flex-col items-center ${digitColor}`}
                  style={{ transform: `translateY(-${digit * 10}%)` }}
                >
                  {DIGITS.map((d) => (
                    <span
                      key={d}
                      className="h-[1.1em] leading-[1.1em] shrink-0 flex items-center justify-center"
                    >
                      {d}
                    </span>
                  ))}
                </span>
              </span>
            </span>
          );
        }

        return (
          <span
            key={`inline-${keyFromRight}`}
            className={`relative inline-block h-[1.15em] leading-[1.15em] overflow-hidden align-bottom ${sizeStyles.slot} ${digitColor}`}
            aria-hidden="true"
          >
            <span
              className="odometer-reel flex flex-col items-center"
              style={{ transform: `translateY(-${digit * 10}%)` }}
            >
              {DIGITS.map((d) => (
                <span
                  key={d}
                  className="h-[1.15em] leading-[1.15em] shrink-0 flex items-center justify-center"
                >
                  {d}
                </span>
              ))}
            </span>
          </span>
        );
      })}
    </span>
  );
};
