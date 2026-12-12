import type {ReactNode} from 'react';
import Layout from '@theme/Layout';
import Heading from '@theme/Heading';
import ThemedImage from '@theme/ThemedImage';
import useBaseUrl from '@docusaurus/useBaseUrl';
import styles from './gallery.module.css';

type Shot = {
  name: string;
  caption: string;
};

// Console captures under docs/ux/console/, each in a light and a dark variant.
// The Docusaurus static directory is docs/ux, so they are served from /console/.
const TOUR: Shot[] = [
  {name: 'login', caption: 'Sign in'},
  {name: 'overview', caption: 'Overview'},
  {name: 'drops', caption: 'Drops'},
  {name: 'connections', caption: 'Connections'},
  {name: 'path', caption: 'Path'},
  {name: 'congestion', caption: 'Congestion'},
  {name: 'capture', caption: 'Capture'},
  {name: 'decode', caption: 'Decode'},
  {name: 'history', caption: 'History'},
  {name: 'firewall', caption: 'Firewall'},
  {name: 'preview', caption: 'Preview'},
  {name: 'lockdown', caption: 'Lockdown'},
  {name: 'policies', caption: 'Policies'},
];

function useThemed(name: string, ext: string) {
  return {
    light: useBaseUrl(`/console/${name}-light.${ext}`),
    dark: useBaseUrl(`/console/${name}-dark.${ext}`),
  };
}

function ShotCard({shot}: {shot: Shot}) {
  return (
    <figure className={styles.shot}>
      <ThemedImage sources={useThemed(shot.name, 'webp')} alt={shot.caption} loading="lazy" />
      <figcaption>{shot.caption}</figcaption>
    </figure>
  );
}

export default function Gallery(): ReactNode {
  return (
    <Layout
      title="Gallery"
      description="A page-by-page tour of the Netra console in light and dark: overview, drops, connections, path, congestion, capture, decode, history, firewall, lockdown and policies.">
      <header className={styles.header}>
        <div className="container">
          <Heading as="h1">Product tour</Heading>
          <p>
            The console, page by page, in light and dark. The captures use
            synthetic data; nothing here comes from a real cluster.
          </p>
        </div>
      </header>
      <main className="container">
        <div className={styles.demo}>
          <ThemedImage
            sources={useThemed('congestion-to-capture', 'gif')}
            alt="Netra demo: a congestion finding to a packet capture"
          />
          <p className={styles.caption}>
            Demo: a congestion finding becomes a filtered, time-bounded packet
            capture.
          </p>
        </div>
        <div className={styles.grid}>
          {TOUR.map((shot) => (
            <ShotCard key={shot.name} shot={shot} />
          ))}
        </div>
      </main>
    </Layout>
  );
}
