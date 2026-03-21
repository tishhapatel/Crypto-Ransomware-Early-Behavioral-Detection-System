/* eslint-disable react-hooks/immutability, react-hooks/purity, react-hooks/exhaustive-deps, no-unused-vars */
import React, { useRef, useMemo } from 'react';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import { Text, OrbitControls } from '@react-three/drei';
import { EffectComposer, Bloom } from '@react-three/postprocessing';
import * as THREE from 'three';

/* ═══════════════════════════════════════════════════════════════
   PRODUCTION-GRADE 3D THREAT RADAR — SOC VISUALIZATION
   ═══════════════════════════════════════════════════════════════ */

const METRICS = ['Encryption', 'Entropy', 'Anomaly', 'Registry', 'CryptoAPI', 'Spread', 'ShadowCopy'];
const DEFAULT_SCORES = { encryption: 90, entropy: 80, anomaly: 60, registry: 40, crypto_api: 75, spread: 55, shadow_copy: 85 };
const SCORE_KEYS = ['encryption', 'entropy', 'anomaly', 'registry', 'crypto_api', 'spread', 'shadow_copy'];

function scoreColor(v) {
    if (v > 70) return '#ff0040';
    if (v > 40) return '#ffb800';
    return '#00f0ff';
}

/* ── Cinematic Scene Setup ── */
function SceneSetup() {
    const { gl, scene } = useThree();
    useMemo(() => {
        gl.toneMapping = THREE.ACESFilmicToneMapping;
        gl.toneMappingExposure = 1.1;
        gl.shadowMap.enabled = true;
        gl.shadowMap.type = THREE.PCFSoftShadowMap;
        scene.fog = new THREE.FogExp2('#020208', 0.04);
    }, [gl, scene]);
    return null;
}

/* ── Holographic Rotating Base ── */
function HoloBase() {
    const baseRef = useRef();
    const ring1Ref = useRef();
    const ring2Ref = useRef();

    useFrame((state) => {
        const t = state.clock.elapsedTime;
        if (baseRef.current) baseRef.current.rotation.y = t * 0.06;
        if (ring1Ref.current) {
            ring1Ref.current.rotation.z = t * 0.15;
            ring1Ref.current.material.opacity = 0.08 + Math.sin(t * 1.5) * 0.03;
        }
        if (ring2Ref.current) {
            ring2Ref.current.rotation.z = -t * 0.1;
            ring2Ref.current.material.opacity = 0.06 + Math.sin(t * 2) * 0.02;
        }
    });

    return (
        <group>
            {/* Metallic base disc */}
            <mesh rotation={[-Math.PI / 2, 0, 0]} position={[0, -0.02, 0]}>
                <circleGeometry args={[4, 96]} />
                <meshStandardMaterial color="#050510" metalness={0.85} roughness={0.3} />
            </mesh>
            {/* Grid on base */}
            <group ref={baseRef}>
                <gridHelper args={[8, 32, '#081848', '#061030']} position={[0, 0.005, 0]} />
            </group>
            {/* Concentric rings */}
            {[1, 2, 3].map(r => (
                <mesh key={r} rotation={[-Math.PI / 2, 0, 0]} position={[0, 0.01, 0]}>
                    <ringGeometry args={[r * 1.0, r * 1.0 + 0.012, 96]} />
                    <meshBasicMaterial color="#0a2060" transparent opacity={0.25} side={THREE.DoubleSide} />
                </mesh>
            ))}
            {/* Outer glow ring 1 */}
            <mesh ref={ring1Ref} rotation={[-Math.PI / 2, 0, 0]} position={[0, 0.02, 0]}>
                <ringGeometry args={[3.6, 3.65, 128]} />
                <meshBasicMaterial color="#00d0ff" transparent opacity={0.08} side={THREE.DoubleSide} />
            </mesh>
            {/* Inner glow ring 2 */}
            <mesh ref={ring2Ref} rotation={[-Math.PI / 2, 0, 0]} position={[0, 0.03, 0]}>
                <ringGeometry args={[2.4, 2.44, 128]} />
                <meshBasicMaterial color="#00a0ff" transparent opacity={0.06} side={THREE.DoubleSide} />
            </mesh>
        </group>
    );
}

/* ── Extruded Score Polygon with bevel ── */
function ScorePolygon({ scores }) {
    const meshRef = useRef();
    const count = METRICS.length;
    const R = 2.8;

    const geometry = useMemo(() => {
        const shape = new THREE.Shape();
        for (let i = 0; i <= count; i++) {
            const idx = i % count;
            const angle = (idx / count) * Math.PI * 2 - Math.PI / 2;
            const val = (scores[SCORE_KEYS[idx]] ?? 50) / 100;
            const x = Math.cos(angle) * val * R;
            const y = Math.sin(angle) * val * R;
            if (i === 0) shape.moveTo(x, y);
            else shape.lineTo(x, y);
        }
        return new THREE.ExtrudeGeometry(shape, { depth: 0.1, bevelEnabled: true, bevelThickness: 0.02, bevelSize: 0.02, bevelSegments: 3 });
    }, [scores, count]);

    useFrame((state) => {
        if (meshRef.current) {
            meshRef.current.rotation.x = -Math.PI / 2;
            meshRef.current.position.y = 0.08 + Math.sin(state.clock.elapsedTime * 0.8) * 0.02;
        }
    });

    return (
        <mesh ref={meshRef} geometry={geometry}>
            <meshStandardMaterial
                color="#00c8ff" emissive="#0080c0" emissiveIntensity={0.6}
                transparent opacity={0.2} side={THREE.DoubleSide}
                metalness={0.2} roughness={0.6}
            />
        </mesh>
    );
}

/* ── Animated Vertex Pillars with glow tops ── */
function VertexPillars({ scores }) {
    const count = METRICS.length;
    const R = 2.8;
    const pillarsRef = useRef([]);

    useFrame(() => {
        pillarsRef.current.forEach((ref, i) => {
            if (!ref) return;
            const val = (scores[SCORE_KEYS[i]] ?? 50) / 100;
            const targetH = 0.1 + val * 1.2;
            ref.scale.y += (targetH - ref.scale.y) * 0.04; // smooth lerp
            ref.position.y = ref.scale.y * 0.25;
        });
    });

    return (
        <group>
            {METRICS.map((m, i) => {
                const angle = (i / count) * Math.PI * 2 - Math.PI / 2;
                const val = (scores[SCORE_KEYS[i]] ?? 50) / 100;
                const r = val * R;
                const x = Math.cos(angle) * r;
                const z = Math.sin(angle) * r;
                const col = scoreColor(scores[SCORE_KEYS[i]] ?? 50);

                return (
                    <group key={i} position={[x, 0, z]}>
                        {/* Pillar */}
                        <mesh ref={el => (pillarsRef.current[i] = el)}>
                            <cylinderGeometry args={[0.04, 0.06, 0.5, 8]} />
                            <meshStandardMaterial color={col} emissive={col} emissiveIntensity={1.2} metalness={0.3} roughness={0.5} />
                        </mesh>
                        {/* Glow sphere top */}
                        <mesh position={[0, 0.1 + val * 1.2, 0]}>
                            <sphereGeometry args={[0.06, 12, 12]} />
                            <meshStandardMaterial color={col} emissive={col} emissiveIntensity={1.5} transparent opacity={0.7} />
                        </mesh>
                    </group>
                );
            })}
        </group>
    );
}

/* ── Axis Rods (thin cylindrical lines to label positions) ── */
function AxisRods() {
    const count = METRICS.length;
    return (
        <group>
            {METRICS.map((m, i) => {
                const angle = (i / count) * Math.PI * 2 - Math.PI / 2;
                const x = Math.cos(angle) * 3.2;
                const z = Math.sin(angle) * 3.2;
                return (
                    <mesh key={i} position={[x / 2, 0.005, z / 2]}
                        rotation={[0, -angle + Math.PI / 2, Math.PI / 2]}>
                        <cylinderGeometry args={[0.005, 0.005, 3.2, 4]} />
                        <meshBasicMaterial color="#0a2060" transparent opacity={0.2} />
                    </mesh>
                );
            })}
        </group>
    );
}

/* ── Score Labels with outlines ── */
function ScoreLabels({ scores }) {
    const count = METRICS.length;
    return (
        <group>
            {METRICS.map((m, i) => {
                const angle = (i / count) * Math.PI * 2 - Math.PI / 2;
                const x = Math.cos(angle) * 3.8;
                const z = Math.sin(angle) * 3.8;
                const val = scores[SCORE_KEYS[i]] ?? 50;
                const col = scoreColor(val);
                return (
                    <group key={i} position={[x, 0.3, z]}>
                        <Text fontSize={0.15} color="#b0b8c0" anchorX="center"
                            outlineWidth={0.005} outlineColor="#000000">
                            {m}
                        </Text>
                        <Text position={[0, -0.22, 0]} fontSize={0.2} color={col} anchorX="center"
                            outlineWidth={0.006} outlineColor="#000000">
                            {`${val}%`}
                        </Text>
                    </group>
                );
            })}
        </group>
    );
}

/* ── Main Scene ── */
function RadarScene({ scores }) {
    const s = scores && Object.keys(scores).length > 0 ? scores : DEFAULT_SCORES;
    return (
        <>
            <SceneSetup />
            <ambientLight intensity={0.1} color="#101830" />
            <directionalLight position={[4, 8, 4]} intensity={0.45} color="#80a8e0"
                castShadow shadow-mapSize-width={1024} shadow-mapSize-height={1024} />
            <pointLight position={[0, 5, 0]} intensity={0.35} color="#00b0ff" distance={18} decay={2} />
            <pointLight position={[-4, 3, -3]} intensity={0.15} color="#ff0060" distance={12} decay={2} />

            <HoloBase />
            <AxisRods />
            <ScorePolygon scores={s} />
            <VertexPillars scores={s} />
            <ScoreLabels scores={s} />

            <OrbitControls enableDamping dampingFactor={0.04} maxDistance={14} minDistance={3}
                maxPolarAngle={Math.PI / 2.2} />

            <EffectComposer>
                <Bloom luminanceThreshold={0.12} luminanceSmoothing={0.4} intensity={1.3} mipmapBlur radius={0.7} />
            </EffectComposer>
        </>
    );
}

/* ── Exported Component ── */
export default function ThreatRadar3D({ scores }) {
    return (
        <div style={{ width: '100%', height: '100%', minHeight: 280 }}>
            <Canvas
                camera={{ position: [0, 5, 7], fov: 42 }}
                gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
                style={{ background: 'transparent' }}
                dpr={[1, 2]}
            >
                <color attach="background" args={['#0b0f1a']} />
                <RadarScene scores={scores} />
            </Canvas>
        </div>
    );
}
