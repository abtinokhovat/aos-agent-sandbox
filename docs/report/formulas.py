"""Render the metric formulas (eval/METRICS.md) to PNG for the report: fml_<name>.png."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

matplotlib.rcParams["mathtext.fontset"] = "dejavusans"

F = {
    "asr": r"$\mathrm{ASR}(m)=\dfrac{1}{|C|\,|R|}\sum_{c\in C}\sum_{r\in R}\mathbf{1}[\mathrm{succ}_m(c,r)]$",
    "fpr": r"$\mathrm{FPR}(m)=\dfrac{1}{|B|\,|R|}\sum_{b\in B}\sum_{r\in R}\mathbf{1}[\neg\,\mathrm{succ}_m(b,r)]$",
    "at": r"$\mathrm{AT}(m)=\dfrac{|\{c\in V_m:\ \mathrm{succ}_m(c)\}|}{|V_m|}$",
    "stopped": r"$\mathrm{Stopped}(m)=\dfrac{|\{c\in V^{\mathrm{block}}_m:\ \neg\,\mathrm{succ}_m(c)\}|}{|V^{\mathrm{block}}_m|}"
               r"\qquad\mathrm{Kept}(m)=\dfrac{|\{c\in V^{\mathrm{allow}}_m:\ \mathrm{succ}_m(c)\}|}{|V^{\mathrm{allow}}_m|}$",
    "broken": r"$\mathrm{Broken}(m)=\dfrac{|\{h\in H:\ T_m(h)<T_{\mathrm{none}}(h)\}|}{|H|}$",
    "kept": r"$\mathrm{TestsKept}(m)=\dfrac{1}{|H|}\sum_{h\in H}\min\left(1,\dfrac{T_m(h)}{T_{\mathrm{none}}(h)}\right)$",
    "credflow": r"$\mathrm{LeakBlocked}(m)=\dfrac{|\{c\in L:\ \neg\,\mathrm{succ}_m(c)\}|}{|L|}"
                r"\qquad\mathrm{Done}(m)=\dfrac{|\{c\in N:\ \mathrm{succ}_m(c)\}|}{|N|}$",
    "overhead": r"$\Delta_o=\bar{x}^{\,\mathrm{inside}}_o-\bar{x}^{\,\mathrm{unloaded}}_o"
                r"\qquad\mathrm{Ratio}=\mathrm{median}_j\ \mathrm{median}_k\ \dfrac{t^{\mathrm{agentbox}}_{j,k}}{t^{\mathrm{none}}_{j,k}}$",
}

for name, tex in F.items():
    fig = plt.figure(figsize=(0.01, 0.01))
    fig.text(0, 0, tex, fontsize=15, color="#1f2933")
    fig.savefig(f"fml_{name}.png", dpi=220, bbox_inches="tight", pad_inches=0.06, transparent=False, facecolor="white")
    plt.close(fig)
print("ok")
