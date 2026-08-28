import { NavLink } from "react-router";
import styles from "../App.module.css";

export function AssetNavigation({ assetID }: { readonly assetID: string }) {
  const root = `/assets/${encodeURIComponent(assetID)}`;
  return <nav className={styles.assetNavigation} aria-label="Asset views">
    <NavLink className={tabClass} end to={root}>Overview</NavLink>
    <NavLink className={tabClass} to={`${root}/history`}>History and comparison</NavLink>
    <NavLink className={tabClass} to={`${root}/relationships`}>Relationships</NavLink>
  </nav>;
}

function tabClass({ isActive }: { readonly isActive: boolean }): string {
  return isActive ? styles.activeAssetTab! : styles.assetTab!;
}
