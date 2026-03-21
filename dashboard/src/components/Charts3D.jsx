/* eslint-disable react-hooks/immutability, react-hooks/purity, react-hooks/exhaustive-deps, no-unused-vars */
import React, { useRef, useMemo } from 'react';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import { Text, OrbitControls, RoundedBox } from '@react-three/drei';
import { EffectComposer, Bloom } from '@react-three/postprocessing';
import * as THREE from 'three';

/* ═══════════════════════════════════════════════════════════════
   PRODUCTION-GRADE SOC CHARTS — 3D VISUALIZATION SUITE
   ═══════════════════════════════════════════════════════════════ */

/* ── Shared SOC Scene Setup ── */
function SOCSetup() {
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

function SOCLights() {
    return (
        <>
            <ambientLight intensity={0.1} color="#101830" />
            <directionalLight position={[5, 8, 4]} intensity={0.45} color="#80a8e0"
                castShadow shadow-mapSize-width={1024} shadow-mapSize-height={1024} />
            <pointLight position={[-4, 5, -3]} intensity={0.25} color="#00a0ff" distance={20} decay={2} />
            <pointLight position={[4, 3, 5]} intensity={0.15} color="#ff0060" distance={15} decay={2} />
        </>
    );
}

function SOCFloor({ size = 12 }) {
    return (
        <group>
            <mesh rotation={[-Math.PI / 2, 0, 0]} position={[0, -0.02, 0]} receiveShadow>
                <planeGeometry args={[size, size]} />
                <meshStandardMaterial color="#030308" metalness={0.85} roughness={0.3} />
            </mesh>
            <gridHelper args={[size, Math.floor(size * 4), '#081848', '#060c30']} position={[0, 0, 0]} />
        </group>
    );
}

function SOCBloom() {
    return (
        <EffectComposer>
            <Bloom luminanceThreshold={0.15} luminanceSmoothing={0.4} intensity={1.1} mipmapBlur radius={0.6} />
        </EffectComposer>
    );
}

/* ══════════════════════════════
   3D BAR CHART
   ══════════════════════════════ */
function Bar3D({ position, height, color, label, value, maxH = 3 }) {
    const ref = useRef();
    const targetH = Math.max(0.05, height) * maxH;

    useFrame(() => {
        if (!ref.current) return;
        ref.current.scale.y += (targetH - ref.current.scale.y) * 0.06;
        ref.current.position.y = ref.current.scale.y * 0.3;
    });

    return (
        <group position={position}>
            <RoundedBox ref={ref} args={[0.5, 0.5, 0.5]} radius={0.05} smoothness={4} castShadow>
                <meshStandardMaterial color={color} emissive={color} emissiveIntensity={0.8}
                    metalness={0.3} roughness={0.4} transparent opacity={0.9} />
            </RoundedBox>
            <sprite position={[0, targetH * 0.6, 0]} scale={[0.8, 0.4, 1]}>
                <spriteMaterial color={color} transparent opacity={0.06} />
            </sprite>
            <Text position={[0, targetH * 0.6 + 0.3, 0]} fontSize={0.15} color="white" anchorX="center"
                outlineWidth={0.006} outlineColor="#000000">
                {value}
            </Text>
            <Text position={[0, -0.3, 0]} fontSize={0.11} color="#506080" anchorX="center" rotation={[-0.2, 0, 0]}
                outlineWidth={0.004} outlineColor="#000000">
                {label}
            </Text>
        </group>
    );
}

export function BarChart3D({ bars, title, height = 320 }) {
    const count = (bars || []).length || 4;
    const spacing = 1.2;
    return (
        <div className="glass-panel p-4" style={{ height, position: 'relative' }}>
            {title && <h3 className="text-gray-400 text-sm font-medium mb-2 relative z-10">{title}</h3>}
            <div style={{ width: '100%', height: `calc(100% - ${title ? 28 : 0}px)` }}>
                <Canvas camera={{ position: [0, 4, 6], fov: 48 }} gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
                    style={{ background: 'transparent' }} dpr={[1, 2]}>
                    <color attach="background" args={['#0b0f1a']} />
                    <SOCSetup /><SOCLights /><SOCFloor size={count * spacing + 2} />
                    {(bars || []).map((b, i) => (
                        <Bar3D key={i} position={[(i - (count - 1) / 2) * spacing, 0, 0]} height={b.normalized} color={b.color} label={b.label} value={b.value} />
                    ))}
                    <OrbitControls enableDamping dampingFactor={0.04} maxDistance={14} minDistance={3} />
                    <SOCBloom />
                </Canvas>
            </div>
        </div>
    );
}

/* ══════════════════════════════
   3D TERRAIN CHART
   ══════════════════════════════ */
function TerrainMesh({ data, color = '#00f0ff', width = 8 }) {
    const geo = useMemo(() => {
        if (!data || data.length < 2) return new THREE.BufferGeometry();
        const n = data.length;
        const depth = 0.4;
        const positions = [], colors = [];
        const c = new THREE.Color(color);
        for (let i = 0; i < n; i++) {
            const x = (i / (n - 1) - 0.5) * width;
            const y = data[i] * 2;
            positions.push(x, y, depth / 2, x, 0, depth / 2, x, y, -depth / 2, x, 0, -depth / 2);
            const intensity = data[i];
            const col = new THREE.Color().lerpColors(new THREE.Color('#0a1a3a'), c, intensity);
            colors.push(col.r, col.g, col.b, col.r * 0.3, col.g * 0.3, col.b * 0.3,
                col.r, col.g, col.b, col.r * 0.3, col.g * 0.3, col.b * 0.3);
        }
        const indices = [];
        for (let i = 0; i < n - 1; i++) {
            const a = i * 4;
            indices.push(a, a + 1, a + 4, a + 1, a + 5, a + 4);
            indices.push(a + 2, a + 6, a + 3, a + 3, a + 6, a + 7);
            indices.push(a, a + 4, a + 2, a + 2, a + 4, a + 6);
        }
        const g = new THREE.BufferGeometry();
        g.setAttribute('position', new THREE.Float32BufferAttribute(positions, 3));
        g.setAttribute('color', new THREE.Float32BufferAttribute(colors, 3));
        g.setIndex(indices);
        g.computeVertexNormals();
        return g;
    }, [data, color, width]);

    return (
        <mesh geometry={geo} castShadow>
            <meshStandardMaterial vertexColors emissive={color} emissiveIntensity={0.4}
                transparent opacity={0.75} side={THREE.DoubleSide} metalness={0.2} roughness={0.6} />
        </mesh>
    );
}

export function TerrainChart3D({ data, color = '#00f0ff', title, height = 320 }) {
    return (
        <div className="glass-panel p-4" style={{ height, position: 'relative' }}>
            {title && <h3 className="text-gray-400 text-sm font-medium mb-2 relative z-10">{title}</h3>}
            <div style={{ width: '100%', height: `calc(100% - ${title ? 28 : 0}px)` }}>
                <Canvas camera={{ position: [0, 3, 5], fov: 48 }} gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
                    style={{ background: 'transparent' }} dpr={[1, 2]}>
                    <color attach="background" args={['#0b0f1a']} />
                    <SOCSetup /><SOCLights /><SOCFloor />
                    <TerrainMesh data={data} color={color} />
                    <OrbitControls enableDamping dampingFactor={0.04} maxDistance={14} minDistance={3} />
                    <SOCBloom />
                </Canvas>
            </div>
        </div>
    );
}

/* ══════════════════════════════
   3D GAUGE SPHERE
   ══════════════════════════════ */
function GaugeSphere({ value, color }) {
    const wireRef = useRef();
    const ring1Ref = useRef();
    const ring2Ref = useRef();
    const fill = value / 100;

    useFrame((state) => {
        const t = state.clock.elapsedTime;
        if (wireRef.current) wireRef.current.rotation.y = t * 0.3;
        if (ring1Ref.current) {
            ring1Ref.current.rotation.z = t * 0.5;
            ring1Ref.current.material.opacity = 0.15 + Math.sin(t * 2) * 0.05;
        }
        if (ring2Ref.current) {
            ring2Ref.current.rotation.x = t * 0.4;
            ring2Ref.current.material.opacity = 0.12 + Math.sin(t * 2.5) * 0.04;
        }
    });

    return (
        <group>
            <mesh ref={wireRef}>
                <sphereGeometry args={[1.1, 32, 32]} />
                <meshStandardMaterial color={color} emissive={color} emissiveIntensity={0.3 + fill * 0.5}
                    transparent opacity={0.15 + fill * 0.2} wireframe />
            </mesh>
            <mesh>
                <sphereGeometry args={[0.3 + fill * 0.6, 24, 24]} />
                <meshStandardMaterial color={color} emissive={color} emissiveIntensity={1.0}
                    transparent opacity={0.4} />
            </mesh>
            {/* Orbital rings */}
            <mesh ref={ring1Ref} rotation={[Math.PI / 3, 0, 0]}>
                <torusGeometry args={[1.4, 0.015, 16, 64]} />
                <meshBasicMaterial color={color} transparent opacity={0.15} />
            </mesh>
            <mesh ref={ring2Ref} rotation={[0, Math.PI / 4, Math.PI / 3]}>
                <torusGeometry args={[1.3, 0.012, 16, 64]} />
                <meshBasicMaterial color={color} transparent opacity={0.12} />
            </mesh>
            <Text position={[0, 0, 1.7]} fontSize={0.4} color="white" anchorX="center"
                outlineWidth={0.008} outlineColor="#000000">
                {`${value}%`}
            </Text>
        </group>
    );
}

export function GaugeChart3D({ value = 0, color = '#00ff9d', title, height = 280 }) {
    return (
        <div className="glass-panel p-4" style={{ height, position: 'relative' }}>
            {title && <h3 className="text-gray-400 text-sm font-medium mb-2 relative z-10">{title}</h3>}
            <div style={{ width: '100%', height: `calc(100% - ${title ? 28 : 0}px)` }}>
                <Canvas camera={{ position: [0, 0.5, 4], fov: 46 }} gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
                    style={{ background: 'transparent' }} dpr={[1, 2]}>
                    <color attach="background" args={['#0b0f1a']} />
                    <SOCSetup /><SOCLights />
                    <GaugeSphere value={value} color={color} />
                    <OrbitControls enableDamping dampingFactor={0.04} enableZoom={false} />
                    <SOCBloom />
                </Canvas>
            </div>
        </div>
    );
}

/* ══════════════════════════════
   3D DRIFT PILLARS
   ══════════════════════════════ */
function DriftPillar({ position, drifted, label, delay = 0 }) {
    const ref = useRef();
    const matRef = useRef();
    const color = drifted ? '#ff0040' : '#00f0ff';
    const targetH = drifted ? 2.5 : 0.5;
    const spawnTime = useRef(null);

    useFrame((state) => {
        const t = state.clock.elapsedTime;
        if (!ref.current) return;

        // Spawn easing
        if (spawnTime.current === null) spawnTime.current = t;
        const elapsed = t - spawnTime.current - delay * 0.1;
        const progress = Math.max(0, Math.min(1, elapsed * 2.5));
        const ease = 1 - Math.pow(1 - progress, 3);

        ref.current.scale.y += ((targetH * ease) - ref.current.scale.y) * 0.05;
        ref.current.position.y = ref.current.scale.y * 0.25;

        // Malicious pulse
        if (matRef.current && drifted) {
            matRef.current.emissiveIntensity = 1.0 + Math.sin(t * 3.5) * 0.3;
        }
    });

    return (
        <group position={position}>
            <mesh ref={ref} castShadow>
                <cylinderGeometry args={[0.12, 0.18, 0.5, 8]} />
                <meshStandardMaterial ref={matRef} color={color} emissive={color} emissiveIntensity={0.9}
                    metalness={0.3} roughness={0.5} />
            </mesh>
            <Text position={[0, targetH * 0.5 + 0.4, 0]} fontSize={0.13} color="white" anchorX="center"
                outlineWidth={0.005} outlineColor="#000000">
                {label}
            </Text>
            <Text position={[0, targetH * 0.5 + 0.22, 0]} fontSize={0.09} anchorX="center"
                color={drifted ? '#ff6060' : '#60ffc0'} outlineWidth={0.004} outlineColor="#000000">
                {drifted ? 'DRIFTED' : 'STABLE'}
            </Text>
        </group>
    );
}

export function DriftChart3D({ items = [], title, height = 320 }) {
    const data = items.length > 0 ? items : [
        { feature: 'entropy', drifted: true }, { feature: 'crypto_api', drifted: false },
        { feature: 'file_mods', drifted: true }, { feature: 'registry', drifted: false },
        { feature: 'shadow_del', drifted: true }, { feature: 'spread', drifted: false },
    ];
    return (
        <div className="glass-panel p-4" style={{ height, position: 'relative' }}>
            {title && <h3 className="text-gray-400 text-sm font-medium mb-2 relative z-10">{title}</h3>}
            <div style={{ width: '100%', height: `calc(100% - ${title ? 28 : 0}px)` }}>
                <Canvas camera={{ position: [0, 4, 7], fov: 46 }} gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
                    style={{ background: 'transparent' }} dpr={[1, 2]}>
                    <color attach="background" args={['#0b0f1a']} />
                    <SOCSetup /><SOCLights /><SOCFloor size={data.length * 1.2 + 3} />
                    {data.map((item, i) => (
                        <DriftPillar key={i} position={[(i - (data.length - 1) / 2) * 1.2, 0, 0]}
                            drifted={item.drifted} label={item.feature || `F${i}`} delay={i} />
                    ))}
                    <OrbitControls enableDamping dampingFactor={0.04} maxDistance={14} minDistance={3} />
                    <SOCBloom />
                </Canvas>
            </div>
        </div>
    );
}

/* ══════════════════════════════
   3D DATA ORBS
   ══════════════════════════════ */
function DataOrb({ position, size, color, label }) {
    const wireRef = useRef();
    const coreRef = useRef();
    const offset = useMemo(() => Math.random() * Math.PI * 2, []);

    useFrame((state) => {
        const t = state.clock.elapsedTime;
        if (wireRef.current) {
            wireRef.current.position.y = position[1] + Math.sin(t + offset) * 0.15;
            wireRef.current.rotation.y = t * 0.3;
            wireRef.current.rotation.x = Math.sin(t * 0.5) * 0.1;
        }
        if (coreRef.current) {
            coreRef.current.position.y = position[1] + Math.sin(t + offset) * 0.15;
            const s = 1 + Math.sin(t * 2 + offset) * 0.05;
            coreRef.current.scale.setScalar(s);
        }
    });

    return (
        <group position={position}>
            <mesh ref={wireRef}>
                <icosahedronGeometry args={[size, 1]} />
                <meshStandardMaterial color={color} emissive={color} emissiveIntensity={0.5}
                    transparent opacity={0.35} wireframe />
            </mesh>
            <mesh ref={coreRef}>
                <icosahedronGeometry args={[size * 0.4, 2]} />
                <meshStandardMaterial color={color} emissive={color} emissiveIntensity={1.0}
                    transparent opacity={0.45} />
            </mesh>
            <Text position={[0, size + 0.45, 0]} fontSize={0.15} color="white" anchorX="center"
                outlineWidth={0.005} outlineColor="#000000">
                {label}
            </Text>
        </group>
    );
}

export function DataOrbs3D({ orbs, title, height = 300 }) {
    const defaultOrbs = [
        { position: [-2, 1, 0], size: 0.6, color: '#00f0ff', label: 'Training' },
        { position: [0, 1.2, 0], size: 0.8, color: '#00ff9d', label: 'Validation' },
        { position: [2, 0.8, 0], size: 0.5, color: '#ffb300', label: 'Test' },
    ];
    return (
        <div className="glass-panel p-4" style={{ height, position: 'relative' }}>
            {title && <h3 className="text-gray-400 text-sm font-medium mb-2 relative z-10">{title}</h3>}
            <div style={{ width: '100%', height: `calc(100% - ${title ? 28 : 0}px)` }}>
                <Canvas camera={{ position: [0, 2, 5], fov: 46 }} gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
                    style={{ background: 'transparent' }} dpr={[1, 2]}>
                    <color attach="background" args={['#020208']} />
                    <SOCSetup /><SOCLights />
                    {(orbs || defaultOrbs).map((o, i) => (
                        <DataOrb key={i} position={o.position} size={o.size} color={o.color} label={o.label} />
                    ))}
                    <OrbitControls enableDamping dampingFactor={0.04} maxDistance={12} minDistance={3} />
                    <SOCBloom />
                </Canvas>
            </div>
        </div>
    );
}
