import React, { useRef, useMemo, useState, useCallback } from 'react';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import { Text, OrbitControls, RoundedBox } from '@react-three/drei';
import { EffectComposer, Bloom } from '@react-three/postprocessing';
import * as THREE from 'three';

/* ═══════════════════════════════════════════════════════════════
   PRODUCTION-GRADE 3D PROCESS TREE — SOC VISUALIZATION
   ═══════════════════════════════════════════════════════════════ */

const RISK_COLORS = { normal: '#00f0ff', suspicious: '#ffb800', malicious: '#ff0040' };
const RISK_EMISSIVE = { normal: 0.6, suspicious: 0.8, malicious: 1.4 };

function getRisk(node) {
    const s = node.risk_score ?? node.score ?? 0;
    if (s > 70) return 'malicious';
    if (s > 40) return 'suspicious';
    return 'normal';
}

/* ── Cinematic Scene Setup ── */
function SceneSetup() {
    const { gl, scene } = useThree();
    useMemo(() => {
        gl.toneMapping = THREE.ACESFilmicToneMapping;
        gl.toneMappingExposure = 1.2;
        gl.shadowMap.enabled = true;
        gl.shadowMap.type = THREE.PCFSoftShadowMap;
        scene.fog = new THREE.FogExp2('#020208', 0.035);
    }, [gl, scene]);
    return null;
}

/* ── SOC Grid Platform ── */
function SOCGrid() {
    const ringRef = useRef();
    useFrame(s => {
        if (ringRef.current) ringRef.current.rotation.y = s.clock.elapsedTime * 0.08;
    });
    return (
        <group>
            {/* Reflective floor */}
            <mesh rotation={[-Math.PI / 2, 0, 0]} position={[0, -0.02, 0]} receiveShadow>
                <planeGeometry args={[30, 30]} />
                <meshStandardMaterial color="#030308" metalness={0.9} roughness={0.3} />
            </mesh>
            {/* Dense neon grid */}
            <gridHelper args={[30, 60, '#081848', '#060c30']} position={[0, 0, 0]} />
            {/* Glow ring */}
            <mesh ref={ringRef} rotation={[-Math.PI / 2, 0, 0]} position={[0, 0.01, 0]}>
                <ringGeometry args={[12, 12.08, 128]} />
                <meshBasicMaterial color="#0080ff" transparent opacity={0.08} side={THREE.DoubleSide} />
            </mesh>
        </group>
    );
}

/* ── Cinematic Lighting Rig ── */
function LightRig() {
    return (
        <>
            <ambientLight intensity={0.12} color="#101830" />
            <directionalLight
                position={[6, 10, 5]} intensity={0.5} color="#80a8e0"
                castShadow shadow-mapSize-width={1024} shadow-mapSize-height={1024}
                shadow-camera-near={0.5} shadow-camera-far={30}
                shadow-camera-left={-12} shadow-camera-right={12}
                shadow-camera-top={12} shadow-camera-bottom={-12}
            />
            <pointLight position={[-5, 6, -4]} intensity={0.3} color="#00a0ff" distance={25} decay={2} />
            <pointLight position={[5, 4, 6]} intensity={0.2} color="#ff0060" distance={20} decay={2} />
            <pointLight position={[0, -2, 0]} intensity={0.15} color="#0040ff" distance={15} decay={2} />
        </>
    );
}

/* ── Process Node (RoundedBox + emissive glow + hover) ── */
function ProcessNode({ position, node, delay = 0 }) {
    const groupRef = useRef();
    const matRef = useRef();
    const [hovered, setHovered] = useState(false);
    const risk = getRisk(node);
    const color = RISK_COLORS[risk];
    const baseEmissive = RISK_EMISSIVE[risk];
    const spawnTime = useRef(null);

    useFrame((state) => {
        const t = state.clock.elapsedTime;
        if (!groupRef.current) return;

        // Spawn easing
        if (spawnTime.current === null) spawnTime.current = t;
        const elapsed = t - spawnTime.current - delay * 0.12;
        const progress = Math.max(0, Math.min(1, elapsed * 3));
        const ease = 1 - Math.pow(1 - progress, 3); // cubic ease-out
        groupRef.current.scale.setScalar(ease * (hovered ? 1.12 : 1));

        // Float
        groupRef.current.position.y = position[1] + Math.sin(t * 1.5 + position[0] * 2) * 0.04;

        // Malicious pulse
        if (matRef.current && risk === 'malicious') {
            matRef.current.emissiveIntensity = baseEmissive + Math.sin(t * 4) * 0.4;
        }
    });

    return (
        <group ref={groupRef} position={position}
            onPointerOver={() => setHovered(true)}
            onPointerOut={() => setHovered(false)}>
            <RoundedBox args={[0.7, 0.35, 0.7]} radius={0.06} smoothness={4} castShadow>
                <meshStandardMaterial
                    ref={matRef}
                    color={color} emissive={color}
                    emissiveIntensity={baseEmissive}
                    metalness={0.4} roughness={0.35}
                    transparent opacity={0.9}
                />
            </RoundedBox>
            {/* Glow sprite */}
            <sprite position={[0, 0, 0]} scale={[1.2, 0.6, 1]}>
                <spriteMaterial color={color} transparent opacity={risk === 'malicious' ? 0.15 : 0.06} />
            </sprite>
            <Text position={[0, 0.42, 0]} fontSize={0.14} color="#d0d8e0" anchorX="center" anchorY="bottom"
                outlineWidth={0.008} outlineColor="#000000">
                {(node.name || node.process_name || 'proc').slice(0, 14)}
            </Text>
            <Text position={[0, 0.28, 0]} fontSize={0.11} color={color} anchorX="center" anchorY="bottom"
                outlineWidth={0.006} outlineColor="#000000">
                {`${node.risk_score ?? node.score ?? 0}%`}
            </Text>
        </group>
    );
}

/* ── TubeGeometry Edge with animated pulse ── */
function TubeEdge({ start, end, color }) {
    const tubeRef = useRef();
    const pulseRef = useRef();

    const { curve, tubeGeo } = useMemo(() => {
        const mid = [(start[0] + end[0]) / 2, Math.max(start[1], end[1]) + 0.6, (start[2] + end[2]) / 2];
        const c = new THREE.QuadraticBezierCurve3(
            new THREE.Vector3(...start),
            new THREE.Vector3(...mid),
            new THREE.Vector3(...end)
        );
        return { curve: c, tubeGeo: new THREE.TubeGeometry(c, 24, 0.02, 6, false) };
    }, [start, end]);

    useFrame((state) => {
        if (pulseRef.current) {
            const t = (state.clock.elapsedTime * 0.4) % 1;
            const pt = curve.getPoint(t);
            pulseRef.current.position.copy(pt);
        }
    });

    return (
        <group>
            <mesh ref={tubeRef} geometry={tubeGeo}>
                <meshBasicMaterial color={color} transparent opacity={0.25} />
            </mesh>
            {/* Traveling light pulse */}
            <mesh ref={pulseRef}>
                <sphereGeometry args={[0.04, 8, 8]} />
                <meshBasicMaterial color={color} transparent opacity={0.7} />
            </mesh>
        </group>
    );
}

/* ── Layout Algorithm (BFS hierarchy) ── */
function computeLayout(nodes, edges) {
    if (!nodes || !nodes.length) return {};
    const adj = {}, incoming = {};
    nodes.forEach(n => { const id = n.id || n.pid; adj[id] = []; incoming[id] = 0; });
    (edges || []).forEach(e => {
        const s = e.source || e.from, t = e.target || e.to;
        if (adj[s]) adj[s].push(t);
        if (incoming[t] !== undefined) incoming[t]++;
    });
    const roots = Object.keys(incoming).filter(k => incoming[k] === 0);
    if (!roots.length && nodes.length) roots.push(nodes[0].id || nodes[0].pid);

    const positions = {}, visited = new Set(), depthCount = {};
    const queue = roots.map((r, i) => ({ id: r, depth: 0, lane: i }));

    while (queue.length) {
        const { id, depth } = queue.shift();
        if (visited.has(id)) continue;
        visited.add(id);
        if (!depthCount[depth]) depthCount[depth] = 0;
        const idx = depthCount[depth]++;
        // Root at Z=0, children pushed negative Z, spread X dynamically
        positions[id] = [idx * 2 - (depthCount[depth] - 1), 0.25, -depth * 2.5];
        (adj[id] || []).forEach(child => {
            if (!visited.has(child)) queue.push({ id: child, depth: depth + 1 });
        });
    }
    nodes.forEach((n, i) => {
        const nid = n.id || n.pid;
        if (!positions[nid]) positions[nid] = [i * 2, 0.25, 0];
    });
    return positions;
}

/* ── Main Scene ── */
function TreeScene({ treeData }) {
    const data = treeData?.nodes?.length ? treeData : {
        nodes: [
            { id: 'svchost', name: 'svchost.exe', risk_score: 15 },
            { id: 'explorer', name: 'explorer.exe', risk_score: 5 },
            { id: 'chrome', name: 'chrome.exe', risk_score: 25 },
            { id: 'cmd', name: 'cmd.exe', risk_score: 55 },
            { id: 'powershell', name: 'powershell.exe', risk_score: 82 },
            { id: 'crypt', name: 'crypt_svc.exe', risk_score: 95 },
            { id: 'wmic', name: 'wmic.exe', risk_score: 40 },
        ],
        edges: [
            { source: 'svchost', target: 'explorer' },
            { source: 'explorer', target: 'chrome' },
            { source: 'explorer', target: 'cmd' },
            { source: 'cmd', target: 'powershell' },
            { source: 'powershell', target: 'crypt' },
            { source: 'cmd', target: 'wmic' },
        ],
    };

    const positions = useMemo(() => computeLayout(data.nodes, data.edges), [data]);
    const nodeMap = useMemo(() => {
        const m = {};
        data.nodes.forEach(n => { m[n.id || n.pid] = n; });
        return m;
    }, [data]);

    return (
        <>
            <SceneSetup />
            <LightRig />
            <SOCGrid />

            {data.nodes.map((node, i) => {
                const nid = node.id || node.pid;
                return <ProcessNode key={nid} position={positions[nid] || [0, 0.25, 0]} node={node} delay={i} />;
            })}

            {(data.edges || []).map((edge, i) => {
                const s = edge.source || edge.from, t = edge.target || edge.to;
                const sp = positions[s], tp = positions[t];
                if (!sp || !tp) return null;
                return <TubeEdge key={i} start={sp} end={tp} color={RISK_COLORS[getRisk(nodeMap[s] || {})]} />;
            })}

            <OrbitControls
                enableDamping dampingFactor={0.04}
                maxDistance={18} minDistance={3}
                maxPolarAngle={Math.PI / 2.2}
            />

            <EffectComposer>
                <Bloom luminanceThreshold={0.15} luminanceSmoothing={0.4} intensity={1.2} mipmapBlur radius={0.65} />
            </EffectComposer>
        </>
    );
}

/* ── Exported Component ── */
export default function ProcessTree3D({ treeData }) {
    return (
        <div style={{ width: '100%', height: '100%', minHeight: 300 }}>
            <Canvas
                camera={{ position: [0, 6, 10], fov: 48 }}
                gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
                style={{ background: 'transparent' }}
                dpr={[1, 2]}
            >
                <color attach="background" args={['#0b0f1a']} />
                <TreeScene treeData={treeData} />
            </Canvas>
        </div>
    );
}
